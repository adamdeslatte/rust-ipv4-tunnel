use crate::connection::{Connection, ConnectionKey, TcpManager, TcpState};
use crate::sending::{sender_task, OutgoingSegment, SendEvent, SendState};
use etherparse::TcpHeaderSlice;
use rand::RngCore;
use std::error::Error;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io;
use tokio::sync::mpsc;
use tokio_tun::Tun;

const TCP_PROTOCOL: u8 = 6;
const TCP_HEADER_LEN: usize = 20;
pub const IP_HEADER_LEN: usize = 20;
static NEXT_IP_ID: AtomicU16 = AtomicU16::new(1);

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
    let (src, dst) = (remote_ip, local_ip);
    let seq = tcph.sequence_number();
    let ack_num = tcph.acknowledgment_number();

    println!(
        "TCP {}:{} -> {}:{} | SYN={} ACK={} FIN={} RST={} | seq={} ack={}",
        src,
        tcph.source_port(),
        dst,
        tcph.destination_port(),
        tcph.syn(),
        tcph.ack(),
        tcph.fin(),
        tcph.rst(),
        seq,
        ack_num,
    );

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
            println!(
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
                let delivered = connection.receive_data(seq, payload);

                if tcph.fin() {
                    let fin_sequence = seq.wrapping_add(payload.len() as u32);
                    connection.queue_fin(fin_sequence);
                }

                let fin_consumed = connection.consume_ready_fin();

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
                use std::io::Write;

                print!("{}", String::from_utf8_lossy(&delivered));
                let _ = std::io::stdout().flush();
            }

            if fin_consumed {
                println!(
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

    println!(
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
    let total_len = IP_HEADER_LEN + TCP_HEADER_LEN + payload.len();

    if total_len > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP packet is too large for an IPv4 packet",
        )
            .into());
    }

    let mut packet = vec![0u8; total_len];

    // IPv4 header.
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());

    let ip_id = NEXT_IP_ID.fetch_add(1, Ordering::Relaxed);
    packet[4..6].copy_from_slice(&ip_id.to_be_bytes());

    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = TCP_PROTOCOL;

    packet[12..16].copy_from_slice(&source_ip.octets());
    packet[16..20].copy_from_slice(&destination_ip.octets());

    let ip_checksum = internet_checksum(&packet[..IP_HEADER_LEN]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    // TCP header.
    let tcp_start = IP_HEADER_LEN;

    packet[tcp_start..tcp_start + 2].copy_from_slice(&source_port.to_be_bytes());
    packet[tcp_start + 2..tcp_start + 4].copy_from_slice(&destination_port.to_be_bytes());
    packet[tcp_start + 4..tcp_start + 8].copy_from_slice(&sequence_number.to_be_bytes());
    packet[tcp_start + 8..tcp_start + 12].copy_from_slice(&acknowledgement_number.to_be_bytes());

    packet[tcp_start + 12] = 5 << 4;
    packet[tcp_start + 13] =
        (if syn { 0x02 } else { 0 }) | (if ack { 0x10 } else { 0 }) | (if fin { 0x01 } else { 0 });

    packet[tcp_start + 14..tcp_start + 16].copy_from_slice(&window_size.to_be_bytes());

    let payload_start = IP_HEADER_LEN + TCP_HEADER_LEN;
    packet[payload_start..].copy_from_slice(payload);

    let tcp_checksum = tcp_checksum_ipv4(source_ip, destination_ip, &packet[tcp_start..]);

    packet[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_checksum.to_be_bytes());

    println!(
        "Writing TCP packet {}:{} -> {}:{} | SYN={} ACK={} FIN={} seq={} ack={}",
        source_ip,
        source_port,
        destination_ip,
        destination_port,
        syn,
        ack,
        fin,
        sequence_number,
        acknowledgement_number,
    );

    let sent = tun.send(&packet).await?;

    if sent != packet.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!(
                "Incomplete TUN packet write: {} of {} bytes",
                sent,
                packet.len()
            ),
        )
            .into());
    }

    println!("TUN write succeeded: {} bytes", sent);

    Ok(())
}

fn tcp_checksum_ipv4(source: Ipv4Addr, destination: Ipv4Addr, tcp_segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + tcp_segment.len());

    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.push(0);
    pseudo.push(TCP_PROTOCOL);
    pseudo.extend_from_slice(&(tcp_segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(tcp_segment);

    internet_checksum(&pseudo)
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

        println!(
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

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = bytes.chunks_exact(2);

    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }

    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    !(sum as u16)
}
