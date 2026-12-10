use crate::connection::{Connection, ConnectionKey, TcpManager, TcpState};
use crate::sending::{sender_task, OutgoingSegment, SendEvent, SendState};
use etherparse::{Ipv4HeaderSlice, TcpHeaderSlice};
use rand::RngCore;
use std::error::Error;
use std::io::Write;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io;
use tokio::sync::mpsc;
use tokio_tun::Tun;

const TCP_PROTOCOL: u8 = 6;
const TCP_HEADER_LEN: usize = 20;
const IP_HEADER_LEN: usize = 20;
static NEXT_IP_ID: AtomicU16 = AtomicU16::new(1);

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

/// Process a validated TCP packet.
pub async fn handle_tcp(
    tun: &Arc<Tun>,
    manager: &Arc<Mutex<TcpManager>>,
    key: ConnectionKey,
    tcph: TcpHeaderSlice<'_>,
    payload: &[u8],
) -> Result<(), Box<dyn Error>> {
    let ConnectionKey {
        local_ip,
        local_port,
        remote_ip,
        remote_port,
    } = key;
    let seq = tcph.sequence_number();
    let ack_num = tcph.acknowledgment_number();

    // Handle an incoming SYN.
    if tcph.syn() && !tcph.ack() {
        let existing = {
            let state = manager
                .lock()
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "TCP manager lock poisoned"))?;

            state.connections.get(&key).map(|connection| {
                (
                    connection.state,
                    connection.client_isn,
                    connection.server_isn,
                )
            })
        };

        // Retransmit SYN-ACK if the client repeats its SYN.
        if let Some((connection_state, client_isn, server_isn)) = existing {
            if connection_state == TcpState::SynReceived && client_isn == seq {
                send_tcp_packet(
                    tun,
                    local_ip,
                    remote_ip,
                    local_port,
                    remote_port,
                    server_isn,
                    client_isn.wrapping_add(1),
                    true,
                    true,
                    false,
                    65535,
                    &[],
                )
                    .await?;
            }

            return Ok(());
        }

        let server_isn = rand::thread_rng().next_u32();

        let connection = Connection::new_pending(key, seq, server_isn, tcph.window_size());

        let listening = {
            let mut state = manager
                .lock()
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "TCP manager lock poisoned"))?;

            state.insert_pending(connection)
        };

        if listening {
            eprintln!(
                "Received SYN from {}:{}; sending SYN-ACK",
                remote_ip, remote_port
            );

            send_tcp_packet(
                &tun,
                local_ip,
                remote_ip,
                local_port,
                remote_port,
                server_isn,
                seq.wrapping_add(1),
                true,
                true,
                false,
                65535,
                &[],
            )
                .await?;
        }

        return Ok(());
    }

    // Handle SYN-ACK for an active connection.
    if tcph.syn() && tcph.ack() {
        let handshake = {
            let mut state = manager.lock().unwrap();

            state.connections.get_mut(&key).and_then(|conn| {
                if conn.receive_syn_ack(seq, ack_num, tcph.window_size()) {
                    Some((
                        true,
                        conn.snd_nxt,
                        conn.rcv_nxt,
                        conn.advertised_receive_window(),
                    ))
                } else if conn.initiated_locally
                    && conn.state == TcpState::Established
                    && conn.client_isn == seq
                    && ack_num == conn.server_isn.wrapping_add(1)
                {
                    // Duplicate SYN-ACK: resend the final ACK.
                    Some((
                        false,
                        conn.server_isn.wrapping_add(1),
                        conn.rcv_nxt,
                        conn.advertised_receive_window(),
                    ))
                } else {
                    None
                }
            })
        };

        if let Some((new_connection, next_seq, next_ack, window)) = handshake {
            send_tcp_packet(
                &tun,
                local_ip,
                remote_ip,
                local_port,
                remote_port,
                next_seq,
                next_ack,
                false,
                true,
                false,
                window,
                &[],
            )
                .await?;

            if new_connection {
                start_connection_io(tun, manager, key)?;
            }
        }

        return Ok(());
    }

    // Handle ACKs for pending, established, and closing connections.
    if tcph.ack() {
        let connection_info = {
            let mut state = manager
                .lock()
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "TCP manager lock poisoned"))?;

            let mut cleanup_needed = false;

            let info = state.connections.get_mut(&key).map(|connection| {
                connection.peer_window = tcph.window_size();

                let _fin_was_acknowledged = connection.acknowledge_fin(ack_num);

                cleanup_needed = connection.state == TcpState::Closed;

                (
                    connection.state,
                    connection.client_isn,
                    connection.server_isn,
                    connection.event_tx.clone(),
                )
            });

            if cleanup_needed {
                state.cleanup_closed_connections();
            }

            info
        };

        let Some((connection_state, client_isn, server_isn, event_tx)) = connection_info else {
            return Ok(());
        };

        if connection_state == TcpState::SynReceived {
            let valid_ack =
                ack_num == server_isn.wrapping_add(1) && seq == client_isn.wrapping_add(1);

            if !valid_ack {
                return Ok(());
            }

            start_connection_io(tun, manager, key)?;
        } else if let Some(event_tx) = event_tx {
            // Forward ACKs to the sender. Its own sequence validation
            // prevents a FIN acknowledgment from freeing data bytes.
            let _ = event_tx
                .send(SendEvent::AckReceived {
                    ack_number: ack_num,
                    advertised_window: tcph.window_size(),
                })
                .await;
        }
    }

    // Handle payload and FIN together. The FIN sequence number comes
    // immediately after this segment's payload.
    if !payload.is_empty() || tcph.fin() {
        let receive_result = {
            let mut state = manager
                .lock()
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "TCP manager lock poisoned"))?;

            state.connections.get_mut(&key).map(|connection| {
                let receive_open = tcph.ack()
                    && matches!(
                        connection.state,
                        TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
                    );
                let delivered = if receive_open {
                    connection.receive_data(seq, payload)
                } else {
                    Vec::new()
                };
                if receive_open && tcph.fin() {
                    connection.queue_fin(seq.wrapping_add(payload.len() as u32));
                }
                let fin_consumed = receive_open && connection.consume_ready_fin();

                (
                    delivered,
                    connection.snd_nxt,
                    connection.rcv_nxt,
                    connection.advertised_receive_window(),
                    fin_consumed,
                    connection.state,
                )
            })
        };

        if let Some((delivered, server_seq, ack_number, window, fin_consumed, new_state)) =
            receive_result
        {
            if !delivered.is_empty() {
                // TCP may split a multibyte character across segments.
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(&delivered)?;
                stdout.flush()?;
            }

            if fin_consumed {
                eprintln!(
                    "\nReceived FIN from {}:{}; connection state is now {:?}.",
                    remote_ip, remote_port, new_state
                );
            }

            // ACK every data/FIN segment, including duplicates and
            // out-of-order segments. rcv_nxt is the cumulative ACK.
            send_tcp_packet(
                &tun,
                local_ip,
                remote_ip,
                local_port,
                remote_port,
                server_seq,
                ack_number,
                false,
                true,
                false,
                window,
                &[],
            )
                .await?;
        }
    }
    Ok(())
}

fn start_connection_io(
    tun: &Arc<Tun>,
    manager: &Arc<Mutex<TcpManager>>,
    key: ConnectionKey,
) -> Result<(), io::Error> {
    let (event_tx, event_rx) = mpsc::channel(100);
    let (segment_tx, mut segment_rx) = mpsc::channel::<OutgoingSegment>(100);

    let (server_isn, peer_window, socket_id) = {
        let mut state = manager
            .lock()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "TCP manager lock poisoned"))?;

        let Some(conn) = state.connections.get(&key) else {
            return Ok(());
        };

        let server_isn = conn.server_isn;
        let peer_window = conn.peer_window;

        let Some(socket_id) = state.establish(&key, event_tx) else {
            return Ok(());
        };

        (server_isn, peer_window, socket_id)
    };

    let send_state = SendState::new(server_isn, peer_window);

    eprintln!(
        "Connection established: {}:{} <-> {}:{} (socket {})",
        key.local_ip, key.local_port, key.remote_ip, key.remote_port, socket_id,
    );

    tokio::spawn(sender_task(send_state, event_rx, segment_tx));

    let writer_tun = Arc::clone(tun);
    let writer_manager = Arc::clone(manager);
    let connection_key = key;

    tokio::spawn(async move {
        while let Some(segment) = segment_rx.recv().await {
            let (ack_number, window) = {
                let mut state = match writer_manager.lock() {
                    Ok(state) => state,
                    Err(_) => {
                        eprintln!("TCP manager lock poisoned in writer");
                        break;
                    }
                };

                match state.connections.get_mut(&connection_key) {
                    Some(connection) => {
                        let segment_end = segment
                            .sequence_number
                            .wrapping_add(segment.payload.len() as u32);

                        if segment_end.wrapping_sub(connection.snd_nxt) < (1u32 << 31) {
                            connection.snd_nxt = segment_end;
                        }

                        (connection.rcv_nxt, connection.advertised_receive_window())
                    }
                    None => break,
                }
            };

            if let Err(e) = send_tcp_packet(
                &writer_tun,
                connection_key.local_ip,
                connection_key.remote_ip,
                connection_key.local_port,
                connection_key.remote_port,
                segment.sequence_number,
                ack_number,
                false,
                true,
                false,
                window,
                &segment.payload,
            )
                .await
            {
                eprintln!("Failed to transmit TCP data: {}", e);
                break;
            }
        }
    });

    Ok(())
}

pub async fn send_tcp_packet(
    tun: &Tun,
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    sequence_number: u32,
    acknowledgement_number: u32,
    syn: bool,
    ack: bool,
    fin: bool,
    window_size: u16,
    payload: &[u8],
) -> Result<(), Box<dyn Error>> {
    let key = ConnectionKey {
        local_ip: source_ip,
        local_port: source_port,
        remote_ip: destination_ip,
        remote_port: destination_port,
    };
    let flags = TcpFlags { syn, fin };
    let packet = encode_tcp(
        key,
        sequence_number,
        ack.then_some(acknowledgement_number),
        window_size,
        flags,
        payload,
    )?;
    let sent = tun.send(&packet).await?;
    if sent != packet.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "Incomplete TUN packet write").into());
    }
    Ok(())
}

#[derive(Default)]
struct TcpFlags {
    syn: bool,
    fin: bool,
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
    let tcp_len = TCP_HEADER_LEN;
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

pub async fn retry_active_syn(
    tun: Arc<Tun>,
    manager: Arc<Mutex<TcpManager>>,
    key: ConnectionKey,
    local_isn: u32,
) {
    const MAX_RETRIES: usize = 3;

    for attempt in 0..=MAX_RETRIES {
        tokio::time::sleep(Duration::from_secs(1)).await;

        let pending = {
            let state = manager.lock().unwrap();

            state
                .connections
                .get(&key)
                .is_some_and(|conn| conn.state == TcpState::SynSent && conn.server_isn == local_isn)
        };

        if !pending {
            return;
        }

        if attempt == MAX_RETRIES {
            let mut state = manager.lock().unwrap();

            if state
                .connections
                .get(&key)
                .is_some_and(|conn| conn.state == TcpState::SynSent && conn.server_isn == local_isn)
            {
                state.remove_connection(&key);
                eprintln!("Connection timed out");
            }

            return;
        }

        if let Err(e) = send_tcp_packet(
            &tun,
            key.local_ip,
            key.remote_ip,
            key.local_port,
            key.remote_port,
            local_isn,
            0,
            true,
            false,
            false,
            65535,
            &[],
        )
            .await
        {
            eprintln!("SYN retransmission failed: {}", e);
            return;
        }
    }
}

pub async fn retry_fin(
    tun: Arc<Tun>,
    manager: Arc<Mutex<TcpManager>>,
    key: ConnectionKey,
    fin_seq: u32,
) {
    const MAX_RETRIES: usize = 3;

    for attempt in 0..=MAX_RETRIES {
        tokio::time::sleep(Duration::from_secs(1)).await;

        let fin_info = {
            let state = match manager.lock() {
                Ok(state) => state,
                Err(_) => {
                    eprintln!("TCP manager lock poisoned during FIN retry");
                    return;
                }
            };

            state.connections.get(&key).and_then(|connection| {
                let fin_is_pending = connection.fin_seq == Some(fin_seq)
                    && matches!(
                        connection.state,
                        TcpState::FinWait1 | TcpState::Closing | TcpState::LastAck
                    );

                if fin_is_pending {
                    Some((connection.rcv_nxt, connection.advertised_receive_window()))
                } else {
                    None
                }
            })
        };

        let Some((ack_number, window)) = fin_info else {
            return;
        };

        if attempt == MAX_RETRIES {
            let mut state = match manager.lock() {
                Ok(state) => state,
                Err(_) => return,
            };

            if let Some(connection) = state.connections.get_mut(&key) {
                if connection.fin_seq == Some(fin_seq)
                    && matches!(
                        connection.state,
                        TcpState::FinWait1 | TcpState::Closing | TcpState::LastAck
                    )
                {
                    connection.state = TcpState::Closed;
                    eprintln!(
                        "FIN acknowledgment timed out for {}:{}",
                        key.remote_ip, key.remote_port
                    );
                }
            }

            state.cleanup_closed_connections();
            return;
        }

        eprintln!(
            "Retransmitting FIN for {}:{} (attempt {}).",
            key.remote_ip,
            key.remote_port,
            attempt + 1
        );

        if let Err(e) = send_tcp_packet(
            &tun,
            key.local_ip,
            key.remote_ip,
            key.local_port,
            key.remote_port,
            fin_seq,
            ack_number,
            false,
            true,
            true,
            window,
            &[],
        )
            .await
        {
            eprintln!("FIN retransmission failed: {}", e);
            return;
        }
    }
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
}
