use crate::connection::{
    lock, Connection, ConnectionKey, SharedConnection, SharedManager, TcpState, DEFAULT_IPV4_MSS,
};
use crate::sending::{sender_task, OutgoingSegment, SendEvent, SendState, INITIAL_RTO};
use etherparse::{Ipv4HeaderSlice, TcpHeaderSlice};
use rand::RngCore;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::time;
use tokio_tun::Tun;
use std::future::Future;

const IP_HEADER_LEN: usize = 20;
const TCP_HEADER_LEN: usize = 20;
const TCP_PROTOCOL: u8 = 6;
const MSS_OPTION_LEN: usize = 4;
const SYN_RETRIES: usize = 5;
const SEGMENT_QUEUE_SIZE: usize = 100;
static NEXT_IP_ID: AtomicU16 = AtomicU16::new(1);

/// Read the peer's MSS from a SYN or SYN-ACK, using the IPv4 default
/// when no usable MSS option is present.
fn advertised_mss(tcp: &TcpHeaderSlice<'_>) -> u16 {
    for option in tcp.options_iterator() {
        if let Ok(etherparse::TcpOptionElement::MaximumSegmentSize(mss)) = option {
            if mss > 0 {
                return mss;
            }
        }
    }
    DEFAULT_IPV4_MSS
}

/// Cap TCP payloads by the peer's MSS and the local interface MTU.
/// Outgoing data packets use fixed IPv4 and TCP headers without options.
fn effective_mss(peer_mss: u16, mtu: usize) -> io::Result<u16> {
    Ok(peer_mss.min(local_mss(mtu)?))
}

/// Calculate the largest payload the TUN interface can carry in one IPv4 TCP packet.
fn local_mss(mtu: usize) -> io::Result<u16> {
    let payload_limit = mtu
        .min(usize::from(u16::MAX))
        .checked_sub(IP_HEADER_LEN + TCP_HEADER_LEN)
        .filter(|limit| *limit > 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN MTU is too small for TCP payloads",
            )
        })?;
    Ok(payload_limit as u16)
}

fn interface_mtu(tun: &Tun) -> io::Result<usize> {
    usize::try_from(tun.mtu().map_err(io::Error::other)?)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

/// Return just the IPv4 payload, using the length and checksum from the header.
pub fn ipv4_payload<'a>(ip: &Ipv4HeaderSlice<'_>, bytes: &'a [u8]) -> Option<&'a [u8]> {
    let header = ip.slice();
    let flags_and_offset = u16::from_be_bytes([header[6], header[7]]);
    // The more-fragments flag and the fragment offset both require reassembly.
    if flags_and_offset & 0x3fff != 0 || internet_checksum(header, 0) != 0 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    bytes.get(header.len()..total_len)
}

/// Validate a TCP segment before using its tuple, sequence numbers, or payload.
pub fn tcp_header<'a>(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    bytes: &'a [u8],
) -> Option<TcpHeaderSlice<'a>> {
    if tcp_checksum_ipv4(source, destination, bytes) != 0 {
        return None;
    }
    TcpHeaderSlice::from_slice(bytes).ok()
}

/// Handle SYN, ACK, and FIN for the socket identified by this packet.
pub async fn handle_tcp(
    tun: &Arc<Tun>,
    manager: &SharedManager,
    key: ConnectionKey,
    tcp: TcpHeaderSlice<'_>,
    payload: &[u8],
) -> io::Result<()> {
    if tcp.rst() || (tcp.syn() && tcp.fin()) || key.local_port == 0 || key.remote_port == 0 {
        return Ok(());
    }
    let existing = lock(manager)?.get_connection(&key);
    let seq = tcp.sequence_number();
    let ack = tcp.acknowledgment_number();

    // An initial SYN creates a pending connection only on a listening port.
    if tcp.syn() && !tcp.ack() {
        if let Some(connection) = existing {
            let retry = {
                let state = lock(&connection)?;
                state.state == TcpState::SynReceived && state.client_isn == seq
            };
            if retry {
                send_handshake(tun, &connection).await?;
            }
        } else {
            let mut pending =
                Connection::new_pending(key, seq, rand::thread_rng().next_u32(), tcp.window_size());
            pending.peer_mss = advertised_mss(&tcp);
            let connection = lock(manager)?.insert_pending(pending);
            if let Some(connection) = connection {
                start_handshake(tun, manager, &connection).await?;
            }
        }
        return Ok(());
    }

    let Some(connection) = existing else {
        return Ok(());
    };
    if !tcp.ack() {
        return Ok(());
    }

    if tcp.syn() {
        // A duplicate SYN-ACK means the final ACK may need to be sent again.
        let reply = {
            let mut state = lock(&connection)?;
            if state.receive_syn_ack(seq, ack, tcp.window_size()) {
                state.peer_mss = advertised_mss(&tcp);
                Some((
                    true,
                    state.snd_nxt,
                    state.rcv_nxt,
                    state.advertised_receive_window(),
                ))
            } else if state.initiated_locally
                && state.event_tx.is_some()
                && matches!(
                    state.state,
                    TcpState::Established
                        | TcpState::CloseWait
                        | TcpState::FinWait1
                        | TcpState::FinWait2
                )
                && state.client_isn == seq
                && ack == state.server_isn.wrapping_add(1)
            {
                Some((
                    false,
                    state.server_isn.wrapping_add(1),
                    state.rcv_nxt,
                    state.advertised_receive_window(),
                ))
            } else {
                None
            }
        };
        if let Some((establish, seq, ack, window)) = reply {
            send_ack(tun, key, seq, ack, window).await?;
            if establish {
                start_connection_io(tun, manager, &connection)?;
            }
        }
        return Ok(());
    }

    let pending = {
        let mut state = lock(&connection)?;
        match state.state {
            TcpState::SynSent | TcpState::Closed => return Ok(()),
            TcpState::SynReceived => {
                if seq != state.rcv_nxt || ack != state.snd_nxt {
                    return Ok(());
                }
                state.peer_window = tcp.window_size();
                true
            }
            _ => false,
        }
    };
    if pending {
        start_connection_io(tun, manager, &connection)?;
    }

    let (delivered, reply, peer_closed, new_state, entered_time_wait) = {
        let mut state = lock(&connection)?;
        let previous = state.state;
        let fin_seq = seq.wrapping_add(payload.len() as u32);
        let duplicate_fin =
            tcp.fin() && !state.receive_open() && fin_seq == state.rcv_nxt.wrapping_sub(1);
        let mut delivered = Vec::new();
        let mut peer_closed = false;
        let reply = match previous {
            TcpState::SynSent | TcpState::SynReceived | TcpState::Closed => false,
            TcpState::TimeWait => {
                if duplicate_fin {
                    state.restart_time_wait();
                }
                duplicate_fin
            }
            _ => {
                let window = u32::from(state.advertised_receive_window());
                let length = payload.len() as u32 + u32::from(tcp.fin());
                let acceptable = if window == 0 {
                    length == 0 && seq == state.rcv_nxt
                } else {
                    seq.wrapping_sub(state.rcv_nxt) < window
                        || state.rcv_nxt.wrapping_sub(seq) < length
                };
                let ack_ahead = (ack.wrapping_sub(state.snd_nxt) as i32) > 0;
                if (!acceptable && !duplicate_fin) || ack_ahead {
                    true
                } else {
                    state.acknowledge_fin(ack);
                    if let Some(tx) = &state.event_tx {
                        let _ = tx.send(SendEvent::AckReceived {
                            sequence_number: seq,
                            ack_number: ack,
                            advertised_window: tcp.window_size(),
                        });
                    }
                    if state.receive_open() {
                        if tcp.fin() {
                            state.queue_fin(fin_seq);
                        }
                        delivered = state.receive_data(seq, payload);
                        peer_closed = state.consume_ready_fin();
                    }
                    tcp.fin() || !payload.is_empty()
                }
            }
        };
        (
            delivered,
            reply.then(|| {
                (
                    state.snd_nxt,
                    state.rcv_nxt,
                    state.advertised_receive_window(),
                )
            }),
            peer_closed,
            state.state,
            previous != TcpState::TimeWait && state.state == TcpState::TimeWait,
        )
    };

    // Start cleanup before packet I/O so an ACK write failure cannot leak the socket.
    if entered_time_wait {
        let (manager, connection) = (manager.clone(), connection.clone());
        tokio::spawn(async move {
            if let Err(error) = expire_time_wait(&manager, &connection).await {
                eprintln!("TIME-WAIT cleanup failed: {}", error);
            }
        });
    }

    if !delivered.is_empty() {
        // TCP may split a multibyte character across segments.
        let mut stdout = io::stdout().lock();
        stdout.write_all(&delivered)?;
        stdout.flush()?;
    }
    if let Some((seq, ack, window)) = reply {
        send_ack(tun, key, seq, ack, window).await?;
    }
    if peer_closed {
        eprintln!(
            "Received FIN from {}:{}; connection state is now {:?}.",
            key.remote_ip, key.remote_port, new_state
        );
    }
    if new_state == TcpState::Closed {
        lock(manager)?.remove_connection(&key, &connection)?;
    }
    Ok(())
}

/// Wait for the current TIME-WAIT deadline, including extensions from duplicate FINs.
/// No mutex is held while sleeping. Removal cancels the socket's I/O tasks.
async fn expire_time_wait(
    manager: &SharedManager,
    connection: &SharedConnection,
) -> io::Result<()> {
    let stop = lock(connection)?.stop.clone();
    loop {
        let deadline = {
            let state = lock(connection)?;
            if state.state != TcpState::TimeWait || stop.is_cancelled() {
                return Ok(());
            }
            let Some(deadline) = state.time_wait_deadline else {
                return Ok(());
            };
            deadline
        };
        tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            _ = time::sleep_until(deadline) => {}
        }
        // Recheck under the socket lock: a duplicate FIN may have extended the deadline.
        let expired = {
            let mut state = lock(connection)?;
            if state.state != TcpState::TimeWait || stop.is_cancelled() {
                return Ok(());
            }
            if state.time_wait_deadline.is_some_and(|d| d <= time::Instant::now()) {
                state.state = TcpState::Closed;
                state.time_wait_deadline = None;
                Some(state.key)
            } else {
                None
            }
        };
        if let Some(key) = expired {
            lock(manager)?.remove_connection(&key, connection)?;
            return Ok(());
        }
    }
}

/// Send the initial SYN or SYN-ACK and start a bounded retry
/// timer for both active and passive TCP handshakes.
///
/// Retries stop when the handshake completes, the connection
/// closes, or the retry limit is exhausted.
pub async fn start_handshake(
    tun: &Arc<Tun>,
    manager: &SharedManager,
    connection: &SharedConnection,
) -> io::Result<()> {
    if let Err(error) = send_handshake(tun, connection).await {
        let key = lock(connection)?.key;
        lock(manager)?.remove_connection(&key, connection)?;
        return Err(error);
    }
    let (tun, manager, connection) = (tun.clone(), manager.clone(), connection.clone());
    tokio::spawn(async move {
        if let Err(error) = retry_handshake(&tun, &manager, &connection).await {
            eprintln!("TCP handshake failed: {}", error);
        }
    });
    Ok(())
}

async fn send_handshake(tun: &Tun, connection: &SharedConnection) -> io::Result<()> {
    let (key, seq, ack, window) = {
        let state = lock(connection)?;
        let ack = match state.state {
            TcpState::SynSent => None,
            TcpState::SynReceived => Some(state.rcv_nxt),
            _ => return Ok(()),
        };
        (
            state.key,
            state.server_isn,
            ack,
            state.advertised_receive_window(),
        )
    };
    let mss = local_mss(interface_mtu(tun)?)?;
    let flags = TcpFlags {
        syn: true,
        // The SYN itself needs space for the four-byte option.
        mss: (usize::from(mss) >= MSS_OPTION_LEN).then_some(mss),
        ..TcpFlags::default()
    };
    send_tcp_packet(tun, key, seq, ack, window, flags, &[]).await
}

/// Retransmit SYN or SYN-ACK packets until the handshake completes,
/// the connection closes, or the retry limit is exhausted.
async fn retry_handshake(
    tun: &Tun,
    manager: &SharedManager,
    connection: &SharedConnection,
) -> io::Result<()> {
    retry_handshake_with(manager, connection, || {
        send_handshake(tun, connection)
    })
        .await
}

/// Run the bounded handshake retry timer independently of packet I/O.
///
/// Separating the timer from transmission allows retransmission,
/// cancellation, and timeout cleanup to be tested without a TUN
/// interface.
async fn retry_handshake_with<F, Fut>(
    manager: &SharedManager,
    connection: &SharedConnection,
    mut retransmit: F,
) -> io::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    let (stop, done) = {
        let state = lock(connection)?;
        (state.stop.clone(), state.handshake_done.clone())
    };

    let mut delay = INITIAL_RTO;
    for attempt in 0..=SYN_RETRIES {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            _ = done.cancelled() => return Ok(()),
            _ = time::sleep(delay) => {}
        }

        let expired = {
            let mut state = lock(connection)?;

            if !matches!(
                state.state,
                TcpState::SynSent | TcpState::SynReceived
            ) || done.is_cancelled() || stop.is_cancelled()
            {
                return Ok(());
            }

            if attempt == SYN_RETRIES {
                state.state = TcpState::Closed;
                Some(state.key)
            } else {
                None
            }
        };

        if let Some(key) = expired {
            lock(manager)?.remove_connection(&key, connection)?;

            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{}:{} timed out", key.remote_ip, key.remote_port),
            ));
        }

        let result = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            _ = done.cancelled() => return Ok(()),
            result = retransmit() => result,
        };
        if let Err(error) = result {
            let key = {
                let mut state = lock(connection)?;
                if done.is_cancelled() || stop.is_cancelled() {
                    return Ok(());
                }
                state.state = TcpState::Closed;
                state.key
            };
            lock(manager)?.remove_connection(&key, connection)?;
            return Err(error);
        }

        // Allow more time after each retransmitted SYN or SYN-ACK.
        delay *= 2;
    }

    Ok(())
}

/// Start the existing sender and writer pair after the three-way handshake.
fn start_connection_io(
    tun: &Arc<Tun>,
    manager: &SharedManager,
    connection: &SharedConnection,
) -> io::Result<()> {
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (segment_tx, mut segment_rx) = mpsc::channel::<OutgoingSegment>(SEGMENT_QUEUE_SIZE);
    // Query the interface before taking the per-connection lock.
    let mtu = interface_mtu(tun)?;
    let (key, send_state, stop) = {
        let state = lock(connection)?;
        let send_state = SendState::new(
            state.server_isn,
            state.peer_window,
            state.rcv_nxt.wrapping_sub(1),
            effective_mss(state.peer_mss, mtu)?,
        );
        (state.key, send_state, state.stop.clone())
    };
    let Some(socket_id) = lock(manager)?.establish(&key, event_tx)? else {
        return Ok(());
    };
    eprintln!(
        "Connection established: {}:{} <-> {}:{} (socket {})",
        key.local_ip, key.local_port, key.remote_ip, key.remote_port, socket_id
    );

    let (sender_manager, sender_connection, sender_stop) =
        (manager.clone(), connection.clone(), stop.clone());
    tokio::spawn(async move {
        tokio::select! {
            _ = sender_stop.cancelled() => {}
            result = sender_task(send_state, event_rx, segment_tx) => {
                if let Err(error) = result {
                    eprintln!("{}:{}: {}", key.remote_ip, key.remote_port, error);
                    if let Ok(mut manager) = lock(&sender_manager) {
                        let _ = manager.remove_connection(&key, &sender_connection);
                    }
                }
            }
        }
    });

    let (tun, connection, manager) = (tun.clone(), connection.clone(), manager.clone());
    tokio::spawn(async move {
        let result: io::Result<()> = tokio::select! {
            _ = stop.cancelled() => Ok(()),
            result = async {
                while let Some(segment) = segment_rx.recv().await {
                    let (ack, window) = {
                        let mut state = lock(&connection)?;
                        if state.state == TcpState::Closed {
                            break;
                        }
                        // Only this socket's lock is needed to update sequence and ACK values.
                        if segment.fin && state.fin_seq.is_none() {
                            state.begin_close(segment.sequence_number);
                        } else {
                            let end = segment.sequence_number.wrapping_add(segment.payload.len() as u32);
                            if (end.wrapping_sub(state.snd_nxt) as i32) > 0 {
                                state.snd_nxt = end;
                            }
                        }
                        (state.rcv_nxt, state.advertised_receive_window())
                    };
                    let flags = TcpFlags { fin: segment.fin, ..TcpFlags::default() };
                    send_tcp_packet(&tun, key, segment.sequence_number, Some(ack), window, flags, &segment.payload).await?;
                }
                Ok(())
            } => result,
        };
        if let Err(error) = result {
            eprintln!("Failed to transmit TCP data: {}", error);
            if let Ok(mut manager) = lock(&manager) {
                let _ = manager.remove_connection(&key, &connection);
            }
        }
    });
    Ok(())
}

#[derive(Default)]
struct TcpFlags {
    syn: bool,
    fin: bool,
    /// The local MSS option sent with a SYN or SYN-ACK.
    mss: Option<u16>,
}

async fn send_ack(
    tun: &Tun,
    key: ConnectionKey,
    seq: u32,
    ack: u32,
    window: u16,
) -> io::Result<()> {
    send_tcp_packet(tun, key, seq, Some(ack), window, TcpFlags::default(), &[]).await
}

async fn send_tcp_packet(
    tun: &Tun,
    key: ConnectionKey,
    seq: u32,
    ack: Option<u32>,
    window: u16,
    flags: TcpFlags,
    payload: &[u8],
) -> io::Result<()> {
    let packet = encode_tcp(key, seq, ack, window, flags, payload)?;
    let sent = tun.send(&packet).await?;
    if sent != packet.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete TUN packet write",
        ));
    }
    Ok(())
}

/// Build the IPv4 and TCP headers, then calculate their checksums.
fn encode_tcp(
    key: ConnectionKey,
    seq: u32,
    ack: Option<u32>,
    window: u16,
    flags: TcpFlags,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mss = flags.mss.filter(|_| flags.syn);
    let tcp_len = TCP_HEADER_LEN + mss.map_or(0, |_| MSS_OPTION_LEN);
    let total_len = IP_HEADER_LEN + tcp_len + payload.len();
    let ip_len = u16::try_from(total_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP packet is too large for IPv4",
        )
    })?;
    let mut packet = vec![0; total_len];

    // IPv4 header.
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&ip_len.to_be_bytes());
    let ip_id = NEXT_IP_ID.fetch_add(1, Ordering::Relaxed);
    packet[4..6].copy_from_slice(&ip_id.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = TCP_PROTOCOL;
    packet[12..16].copy_from_slice(&key.local_ip.octets());
    packet[16..20].copy_from_slice(&key.remote_ip.octets());
    let ip_checksum = internet_checksum(&packet[..IP_HEADER_LEN], 0);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    // TCP header.
    let tcp = &mut packet[IP_HEADER_LEN..];
    tcp[0..2].copy_from_slice(&key.local_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&key.remote_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.unwrap_or(0).to_be_bytes());
    tcp[12] = ((tcp_len / 4) as u8) << 4;
    tcp[13] = u8::from(flags.fin) | (u8::from(flags.syn) << 1) | (u8::from(ack.is_some()) << 4);
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
    if let Some(mss) = mss {
        let [high, low] = mss.to_be_bytes();
        tcp[TCP_HEADER_LEN..tcp_len].copy_from_slice(&[2, MSS_OPTION_LEN as u8, high, low]);
    }
    tcp[tcp_len..].copy_from_slice(payload);
    let checksum = tcp_checksum_ipv4(key.local_ip, key.remote_ip, tcp);
    tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
    Ok(packet)
}

/// Include the IPv4 addresses, protocol, and TCP length in the TCP checksum.
fn tcp_checksum_ipv4(source: Ipv4Addr, destination: Ipv4Addr, tcp_segment: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&source.octets());
    pseudo[4..8].copy_from_slice(&destination.octets());
    pseudo[9] = TCP_PROTOCOL;
    pseudo[10..12].copy_from_slice(&(tcp_segment.len() as u16).to_be_bytes());
    internet_checksum(tcp_segment, checksum_sum(&pseudo))
}

fn checksum_sum(bytes: &[u8]) -> u32 {
    let mut sum = 0;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    sum
}

/// Fold the 16-bit words using one's complement arithmetic.
fn internet_checksum(bytes: &[u8], initial_sum: u32) -> u16 {
    let mut sum = initial_sum + checksum_sum(bytes);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> ConnectionKey {
        ConnectionKey {
            local_ip: Ipv4Addr::new(10, 0, 0, 1),
            local_port: 2000,
            remote_ip: Ipv4Addr::new(10, 0, 0, 0),
            remote_port: 50000,
        }
    }

    #[test]
    fn ipv4_length_excludes_padding_and_rejects_fragments() {
        let mut packet =
            encode_tcp(key(), 10, Some(20), 1000, TcpFlags::default(), b"abc").unwrap();
        let length = packet.len();
        packet.extend_from_slice(&[0xff, 0xff]);
        let ip = Ipv4HeaderSlice::from_slice(&packet).unwrap();
        let tcp_bytes = ipv4_payload(&ip, &packet).unwrap();
        assert_eq!(tcp_bytes.len(), length - IP_HEADER_LEN);
        assert!(tcp_header(key().local_ip, key().remote_ip, tcp_bytes).is_some());
        assert!(ipv4_payload(&ip, &packet[..length - 1]).is_none());

        packet[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        packet[10..12].fill(0);
        let checksum = internet_checksum(&packet[..IP_HEADER_LEN], 0);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        let ip = Ipv4HeaderSlice::from_slice(&packet).unwrap();
        assert!(ipv4_payload(&ip, &packet).is_none());
    }

    #[test]
    fn corrupt_headers_and_payload_are_rejected() {
        let packet = encode_tcp(key(), 10, Some(20), 1000, TcpFlags::default(), b"abc").unwrap();
        let mut ip_packet = packet.clone();
        ip_packet[8] ^= 1;
        let ip = Ipv4HeaderSlice::from_slice(&ip_packet).unwrap();
        assert!(ipv4_payload(&ip, &ip_packet).is_none());
        for changed in [IP_HEADER_LEN + 8, IP_HEADER_LEN + TCP_HEADER_LEN] {
            let mut tcp_packet = packet.clone();
            tcp_packet[changed] ^= 1;
            assert!(tcp_header(
                key().local_ip,
                key().remote_ip,
                &tcp_packet[IP_HEADER_LEN..]
            )
                .is_none());
        }
    }

    /// Construct a TCP SYN header with optional MSS information.
    fn syn_with_mss(mss: Option<u16>) -> Vec<u8> {
        let header_len = if mss.is_some() { 24 } else { 20 };
        let mut header = vec![0u8; header_len];

        // Set the TCP data offset and SYN flag.
        header[12] = ((header_len / 4) as u8) << 4;
        header[13] = 0x02;

        if let Some(value) = mss {
            // TCP MSS option: kind 2, length 4.
            header[20] = 2;
            header[21] = 4;
            header[22..24].copy_from_slice(&value.to_be_bytes());
        }

        header
    }

    #[test]
    fn peer_advertised_mss_is_recognized() {
        let bytes = syn_with_mss(Some(1200));
        let tcp = TcpHeaderSlice::from_slice(&bytes).unwrap();

        assert_eq!(advertised_mss(&tcp), 1200);
    }

    #[test]
    fn missing_mss_uses_ipv4_default() {
        let bytes = syn_with_mss(None);
        let tcp = TcpHeaderSlice::from_slice(&bytes).unwrap();

        assert_eq!(advertised_mss(&tcp), DEFAULT_IPV4_MSS);
        assert_eq!(advertised_mss(&tcp), 536);
    }

    #[test]
    fn zero_mss_uses_ipv4_default() {
        let bytes = syn_with_mss(Some(0));
        let tcp = TcpHeaderSlice::from_slice(&bytes).unwrap();

        assert_eq!(advertised_mss(&tcp), DEFAULT_IPV4_MSS);
    }

    #[test]
    fn effective_mss_respects_smaller_peer_limit() {
        assert_eq!(effective_mss(500, 1500).unwrap(), 500);
    }

    #[test]
    fn effective_mss_respects_local_mtu() {
        assert_eq!(effective_mss(2000, 1500).unwrap(), 1460);
    }

    #[test]
    fn effective_mss_rejects_insufficient_mtu() {
        assert!(effective_mss(1000, 40).is_err());
        assert!(effective_mss(1000, 20).is_err());
    }

    #[test]
    fn effective_mss_supports_small_valid_mtu() {
        assert_eq!(effective_mss(1000, 41).unwrap(), 1);
    }

    #[test]
    fn mss_is_encoded_on_syn_and_syn_ack() {
        let mss = local_mss(1500).unwrap();
        for ack in [None, Some(20)] {
            let flags = TcpFlags { syn: true, mss: Some(mss), ..TcpFlags::default() };
            let packet = encode_tcp(key(), 10, ack, 1000, flags, &[]).unwrap();
            let ip = Ipv4HeaderSlice::from_slice(&packet).unwrap();
            let bytes = ipv4_payload(&ip, &packet).unwrap();
            let tcp = tcp_header(key().local_ip, key().remote_ip, bytes).unwrap();
            assert!(tcp.syn());
            assert_eq!(tcp.ack(), ack.is_some());
            assert_eq!(bytes.len(), TCP_HEADER_LEN + MSS_OPTION_LEN);
            assert_eq!(advertised_mss(&tcp), 1460);
        }
    }

    #[test]
    fn mss_respects_the_ipv4_length_limit() {
        assert_eq!(
            local_mss(100_000).unwrap() as usize + IP_HEADER_LEN + TCP_HEADER_LEN,
            usize::from(u16::MAX),
        );
    }

    /// Create a registered passive connection without a TUN interface.
    fn pending_handshake() -> (SharedManager, SharedConnection) {
        let mut manager = crate::connection::TcpManager::new();

        assert!(manager.register_listener(key().local_port));

        let connection = manager
            .insert_pending(Connection::new_pending(
                key(),
                1000,
                2000,
                65535,
            ))
            .unwrap();

        (
            Arc::new(std::sync::Mutex::new(manager)),
            connection,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn passive_handshake_retries_and_expires() {
        let (manager, connection) = pending_handshake();
        let start = time::Instant::now();
        let mut retry_times = Vec::new();

        let result = retry_handshake_with(
            &manager,
            &connection,
            || {
                retry_times.push(start.elapsed().as_secs());
                std::future::ready(Ok(()))
            },
        )
        .await;

        assert_eq!(retry_times, [1, 3, 7, 15, 31]);
        assert_eq!(start.elapsed().as_secs(), 63);
        assert_eq!(
            result.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );

        let state = lock(&connection).unwrap();
        assert_eq!(state.state, TcpState::Closed);
        assert!(state.stop.is_cancelled());
        drop(state);

        assert!(lock(&manager)
            .unwrap()
            .get_connection(&key())
            .is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn established_handshake_does_not_retransmit() {
        let (manager, connection) = pending_handshake();

        let (event_tx, _event_rx) = mpsc::unbounded_channel();

        let socket_id = lock(&manager)
            .unwrap()
            .establish(&key(), event_tx)
            .unwrap()
            .unwrap();

        let mut retransmissions = 0;

        let result = retry_handshake_with(
            &manager,
            &connection,
            || {
                retransmissions += 1;
                std::future::ready(Ok(()))
            },
        )
            .await;

        assert!(result.is_ok());
        assert_eq!(retransmissions, 0);

        let state = lock(&connection).unwrap();
        assert_eq!(state.state, TcpState::Established);
        assert!(state.handshake_done.is_cancelled());
        assert!(!state.stop.is_cancelled());
        drop(state);

        assert!(lock(&manager)
            .unwrap()
            .get_by_socket_id(socket_id)
            .is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_can_complete_after_first_retry() {
        let (manager, connection) = pending_handshake();
        let mut retransmissions = 0;

        let (event_tx, _event_rx) = mpsc::unbounded_channel();

        let result = retry_handshake_with(
            &manager,
            &connection,
            || {
                retransmissions += 1;

                let socket_id = lock(&manager)
                    .unwrap()
                    .establish(&key(), event_tx.clone())
                    .unwrap();

                assert!(socket_id.is_some());

                std::future::ready(Ok(()))
            },
        )
            .await;

        assert!(result.is_ok());
        assert_eq!(retransmissions, 1);

        let state = lock(&connection).unwrap();
        assert_eq!(state.state, TcpState::Established);
        assert!(state.handshake_done.is_cancelled());
        assert!(!state.stop.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn removed_handshake_stops_retransmitting() {
        let (manager, connection) = pending_handshake();

        lock(&manager)
            .unwrap()
            .remove_connection(&key(), &connection)
            .unwrap();

        let mut retransmissions = 0;

        let result = retry_handshake_with(
            &manager,
            &connection,
            || {
                retransmissions += 1;
                std::future::ready(Ok(()))
            },
        )
            .await;

        assert!(result.is_ok());
        assert_eq!(retransmissions, 0);
        assert!(lock(&connection).unwrap().stop.is_cancelled());

        assert!(lock(&manager)
            .unwrap()
            .get_connection(&key())
            .is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn active_handshake_retains_retry_behavior() {
        let mut manager = crate::connection::TcpManager::new();

        let connection = manager
            .create_active(
                key().local_ip,
                key().remote_ip,
                key().remote_port,
                2000,
            )
            .unwrap();

        let active_key = lock(&connection).unwrap().key;
        let manager = Arc::new(std::sync::Mutex::new(manager));

        let mut retransmissions = 0;

        let result = retry_handshake_with(
            &manager,
            &connection,
            || {
                retransmissions += 1;
                std::future::ready(Ok(()))
            },
        )
            .await;

        assert_eq!(retransmissions, SYN_RETRIES);
        assert_eq!(
            result.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );

        assert!(lock(&manager)
            .unwrap()
            .get_connection(&active_key)
            .is_none());

        assert!(lock(&connection).unwrap().stop.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn failed_retransmission_removes_pending_connection() {
        let (manager, connection) = pending_handshake();

        let result = retry_handshake_with(
            &manager,
            &connection,
            || {
                std::future::ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Simulated transmission failure",
                )))
            },
        )
            .await;

        assert_eq!(
            result.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );

        assert!(lock(&manager)
            .unwrap()
            .get_connection(&key())
            .is_none());

        assert!(lock(&connection).unwrap().stop.is_cancelled());
    }

    fn time_wait_socket() -> (SharedManager, SharedConnection, u32) {
        let (manager, connection) = pending_handshake();
        let (tx, _rx) = mpsc::unbounded_channel();
        let id = lock(&manager).unwrap().establish(&key(), tx).unwrap().unwrap();
        {
            let mut state = lock(&connection).unwrap();
            let fin = state.snd_nxt;
            state.begin_close(fin);
            assert!(state.acknowledge_fin(fin.wrapping_add(1)));
            let seq = state.rcv_nxt;
            assert!(state.receive_fin(seq));
            assert_eq!(state.state, TcpState::TimeWait);
        }
        (manager, connection, id)
    }

    #[tokio::test(start_paused = true)]
    async fn time_wait_expires_and_removes_socket() {
        let (manager, connection, id) = time_wait_socket();
        let start = time::Instant::now();
        let (expiry, ()) = tokio::join!(
            expire_time_wait(&manager, &connection),
            async {
                crate::connection::close_connections(&manager).await.unwrap();
                assert!(start.elapsed() >= crate::connection::TIME_WAIT_DURATION);
            },
        );
        expiry.unwrap();
        assert!(lock(&manager).unwrap().get_connection(&key()).is_none());
        assert!(lock(&manager).unwrap().get_by_socket_id(id).is_none());
        let state = lock(&connection).unwrap();
        assert_eq!(state.state, TcpState::Closed);
        assert!(state.stop.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn time_wait_restart_extends_expiration() {
        let (manager, connection, _) = time_wait_socket();
        let duration = crate::connection::TIME_WAIT_DURATION;
        let restart = async {
            time::sleep(duration / 2).await;
            lock(&connection).unwrap().restart_time_wait();
            time::sleep(duration / 2).await;
            assert!(lock(&manager).unwrap().get_connection(&key()).is_some());
        };
        let start = time::Instant::now();
        let (result, ()) = tokio::join!(expire_time_wait(&manager, &connection), restart);
        result.unwrap();
        assert!(start.elapsed() >= duration + duration / 2);
        assert!(lock(&manager).unwrap().get_connection(&key()).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn time_wait_timer_stops_after_removal() {
        let (manager, connection, _) = time_wait_socket();
        lock(&manager).unwrap().remove_connection(&key(), &connection).unwrap();
        let start = time::Instant::now();
        expire_time_wait(&manager, &connection).await.unwrap();
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn simultaneous_close_sets_time_wait_deadline() {
        let (manager, connection) = pending_handshake();
        let (tx, _rx) = mpsc::unbounded_channel();
        lock(&manager).unwrap().establish(&key(), tx).unwrap().unwrap();
        {
            let mut state = lock(&connection).unwrap();
            let fin = state.snd_nxt;
            state.begin_close(fin);
            let seq = state.rcv_nxt;
            assert!(state.receive_fin(seq));
            assert_eq!(state.state, TcpState::Closing);
            assert!(state.acknowledge_fin(fin.wrapping_add(1)));
            assert_eq!(state.state, TcpState::TimeWait);
            assert!(state.time_wait_deadline.is_some());
        }
        expire_time_wait(&manager, &connection).await.unwrap();
        assert!(lock(&manager).unwrap().get_connection(&key()).is_none());
    }
}
