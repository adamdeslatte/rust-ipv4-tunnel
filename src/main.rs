mod connection;
mod sending;

use connection::{Connection, ConnectionKey, TcpManager, TcpState};
use sending::{sender_task, OutgoingSegment, SendEvent, SendState};

use etherparse::IpNumber;
use futures::StreamExt;
use rand::RngCore;
use std::error::Error;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io;
use tokio::sync::mpsc;
use tokio_util::codec::{FramedRead, LinesCodec};
use tokio_tun::Tun;

const TCP_PROTOCOL: u8 = 6;
const TCP_HEADER_LEN: usize = 20;
const IP_HEADER_LEN: usize = 20;

static NEXT_IP_ID: AtomicU16 = AtomicU16::new(1);

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let tun = Arc::new(
        match Tun::builder()
            .name("tun0")
            .tap(false)
            .packet_info(false)
            .up()
            .address(Ipv4Addr::new(10, 0, 0, 0))
            .destination(Ipv4Addr::new(10, 0, 0, 1))
            .broadcast(Ipv4Addr::BROADCAST)
            .netmask(Ipv4Addr::new(255, 255, 255, 0))
            .try_build()
        {
            Ok(tun) => tun,
            Err(e) => {
                eprintln!("Error creating TUN: {}", e);
                return Ok(());
            }
        },
    );

    println!("-----------");
    println!("tun created");
    println!("-----------");

    println!(
        "┌ name: {}\n├ fd: {}\n├ mtu: {}\n├ flags: {}\n├ address: {}\n├ destination: {}\n├ broadcast: {}\n└ netmask: {}",
        tun.name(),
        tun.as_raw_fd(),
        tun.mtu().unwrap(),
        tun.flags().unwrap(),
        tun.address().unwrap(),
        tun.destination().unwrap(),
        tun.broadcast().unwrap(),
        tun.netmask().unwrap(),
    );

    println!("---------------------");
    println!("ping 10.0.0.1 to test");
    println!("---------------------");

    let manager = Arc::new(Mutex::new(TcpManager::new()));

    let packet_manager = Arc::clone(&manager);
    let tun_clone = Arc::clone(&tun);

    tokio::spawn(async move {
        if let Err(e) = packet_listener(tun_clone, packet_manager).await {
            eprintln!("Packet listener stopped: {}", e);
        }
    });

    stdin_listener(manager).await?;

    Ok(())
}

async fn stdin_listener(
    manager: Arc<Mutex<TcpManager>>,
) -> Result<(), Box<dyn Error>> {
    let mut stdin = FramedRead::new(io::stdin(), LinesCodec::new());

    loop {
        let input = match stdin.next().await {
            Some(Ok(line)) => line,
            Some(Err(e)) => {
                eprintln!("Error reading command: {}", e);
                continue;
            }
            None => break,
        };

        let mut parts = input.splitn(3, char::is_whitespace);
        let command = parts.next().unwrap_or("").to_ascii_lowercase();
        let arg1 = parts.next().unwrap_or("").trim();
        let arg2 = parts.next().unwrap_or("").trim();

        match command.as_str() {
            "a" | "accept" => {
                let port: u16 = match arg1.parse() {
                    Ok(port) if port > 0 => port,
                    _ => {
                        eprintln!("Usage: accept <port>");
                        continue;
                    }
                };

                let mut state = manager.lock().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::Other,
                        "TCP manager lock poisoned",
                    )
                })?;

                if state.register_listener(port) {
                    println!("Listening for TCP connections on port {}", port);
                } else {
                    eprintln!("Port {} already has a listener", port);
                }
            }

            "send" => {
                let socket_id: u32 = match arg1.parse() {
                    Ok(id) => id,
                    Err(_) => {
                        eprintln!("Usage: send <socket_id> <data>");
                        continue;
                    }
                };

                if arg2.is_empty() {
                    eprintln!("Usage: send <socket_id> <data>");
                    continue;
                }

                let event_tx = {
                    let state = manager.lock().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::Other,
                            "TCP manager lock poisoned",
                        )
                    })?;

                    state
                        .get_by_socket_id(socket_id)
                        .and_then(|connection| connection.event_tx.clone())
                };

                match event_tx {
                    Some(tx) => {
                        if tx
                            .send(SendEvent::QueueData(arg2.as_bytes().to_vec()))
                            .await
                            .is_err()
                        {
                            eprintln!(
                                "Sender for socket {} is no longer available",
                                socket_id
                            );
                        }
                    }
                    None => {
                        eprintln!("No established connection for socket {}", socket_id);
                    }
                }
            }

            "exit" => break,

            "" => continue,

            _ => {
                eprintln!("Unknown command: {}", command);
                eprintln!("Available commands: accept <port>, send <socket_id> <data>, exit");
            }
        }
    }

    Ok(())
}

async fn packet_listener(
    tun: Arc<Tun>,
    manager: Arc<Mutex<TcpManager>>,
) -> Result<(), Box<dyn Error>> {
    let mut buf = [0u8; 1500];

    loop {
        let nbytes = tun.recv(&mut buf[..]).await?;

        if nbytes == 0 {
            continue;
        }

        let ip_version = buf[0] >> 4;

        match ip_version {
            6 => continue,
            4 => {}
            version => {
                eprintln!("Ignoring packet with unknown IP version: {}", version);
                continue;
            }
        }

        let iph = match etherparse::Ipv4HeaderSlice::from_slice(&buf[..nbytes]) {
            Ok(header) => header,
            Err(e) => {
                eprintln!("An error occurred while parsing IP packet: {:?}", e);
                continue;
            }
        };

        let src = iph.source_addr();
        let dst = iph.destination_addr();

        match iph.protocol() {
            IpNumber::ICMP => {
                println!(
                    "Got an ICMP ping from {} to {}. The TUN interface is probably working.",
                    src, dst
                );
                continue;
            }
            IpNumber::TCP => {
                println!(
                    "Got a TCP packet from {} to {}.",
                    src, dst
                );
            }
            _ => continue,
        }

        let ip_header_len = iph.slice().len();

        let tcph = match etherparse::TcpHeaderSlice::from_slice(
            &buf[ip_header_len..nbytes],
        ) {
            Ok(header) => header,
            Err(e) => {
                eprintln!("An error occurred while parsing TCP packet: {:?}", e);
                continue;
            }
        };

        let local_ip = dst;
        let remote_ip = src;
        let local_port = tcph.destination_port();
        let remote_port = tcph.source_port();

        let key = ConnectionKey {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
        };

        let seq = tcph.sequence_number();
        let ack_num = tcph.acknowledgment_number();

        let tcp_header_len = tcph.slice().len();
        let payload_start = ip_header_len + tcp_header_len;
        let payload = buf[payload_start..nbytes].to_vec();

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
                let state = manager.lock().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::Other,
                        "TCP manager lock poisoned",
                    )
                })?;

                state.connections.get(&key).map(|connection| {
                    (
                        connection.state,
                        connection.client_isn,
                        connection.server_isn,
                    )
                })
            };

            // Retransmit the SYN-ACK if the client repeats its SYN.
            if let Some((connection_state, client_isn, server_isn)) = existing {
                if connection_state == TcpState::SynReceived
                    && client_isn == seq
                {
                    send_tcp_packet(
                        &tun,
                        local_ip,
                        remote_ip,
                        local_port,
                        remote_port,
                        server_isn,
                        client_isn.wrapping_add(1),
                        true,
                        true,
                        65535,
                        &[],
                    )
                        .await?;
                }

                continue;
            }

            let server_isn = rand::thread_rng().next_u32();

            let connection = Connection::new_pending(
                key,
                seq,
                server_isn,
                tcph.window_size(),
            );

            let listening = {
                let mut state = manager.lock().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::Other,
                        "TCP manager lock poisoned",
                    )
                })?;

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
                    65535,
                    &[],
                )
                    .await?;
            }

            continue;
        }

        // Handle ACKs for pending or established connections.
        if tcph.ack() {
            let connection_info = {
                let state = manager.lock().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::Other,
                        "TCP manager lock poisoned",
                    )
                })?;

                state.connections.get(&key).map(|connection| {
                    (
                        connection.state,
                        connection.client_isn,
                        connection.server_isn,
                        connection.peer_window,
                        connection.event_tx.clone(),
                    )
                })
            };

            let Some((
                         connection_state,
                         client_isn,
                         server_isn,
                         peer_window,
                         existing_event_tx,
                     )) = connection_info
            else {
                continue;
            };

            if connection_state == TcpState::SynReceived {
                let valid_ack =
                    ack_num == server_isn.wrapping_add(1)
                        && seq == client_isn.wrapping_add(1);

                if !valid_ack {
                    continue;
                }

                let (event_tx, event_rx) = mpsc::channel(100);
                let (segment_tx, mut segment_rx) = mpsc::channel::<OutgoingSegment>(100);

                let send_state = SendState::new(server_isn, peer_window);

                let socket_id = {
                    let mut state = manager.lock().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::Other,
                            "TCP manager lock poisoned",
                        )
                    })?;

                    state.establish(&key, event_tx)
                };

                if let Some(socket_id) = socket_id {
                    println!(
                        "Connection established: {}:{} <-> {}:{} (socket {})",
                        local_ip,
                        local_port,
                        remote_ip,
                        remote_port,
                        socket_id,
                    );

                    tokio::spawn(sender_task(
                        send_state,
                        event_rx,
                        segment_tx,
                    ));

                    let writer_tun = Arc::clone(&tun);
                    let writer_manager = Arc::clone(&manager);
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
                                        // The end of this segment is the next sequence number
                                        // after its payload.
                                        let segment_end = segment
                                            .sequence_number
                                            .wrapping_add(segment.payload.len() as u32);

                                        // Advance snd_nxt for new data, but never move it
                                        // backwards when retransmitting an earlier segment.
                                        if segment_end.wrapping_sub(connection.snd_nxt) < (1u32 << 31) {
                                            connection.snd_nxt = segment_end;
                                        }

                                        (
                                            connection.rcv_nxt,
                                            connection.receive_window,
                                        )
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
                }
            } else if connection_state == TcpState::Established {
                if let Some(event_tx) = existing_event_tx {
                    let _ = event_tx
                        .send(SendEvent::AckReceived {
                            ack_number: ack_num,
                            advertised_window: tcph.window_size(),
                        })
                        .await;
                }
            }
        }

        if !payload.is_empty() {
            let receive_info = {
                let mut state = manager.lock().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::Other,
                        "TCP manager lock poisoned",
                    )
                })?;

                if let Some(connection) = state.connections.get_mut(&key) {
                    if connection.state == TcpState::Established {
                        let accepted = seq == connection.rcv_nxt;

                        if accepted {
                            connection.rcv_nxt = connection
                                .rcv_nxt
                                .wrapping_add(payload.len() as u32);
                        }

                        Some((
                            connection.snd_nxt,
                            connection.rcv_nxt,
                            connection.receive_window,
                            accepted,
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            if let Some((server_seq, ack_number, window, accepted)) = receive_info {
                /*
                eprintln!(
                    "RECEIVE DEBUG: seq={}, ack_expected={}, payload_len={}, accepted={}",
                    seq,
                    ack_number,
                    payload.len(),
                    accepted
                );
                */

                if accepted {
                    use std::io::Write;
                    print!("{}", String::from_utf8_lossy(&payload));
                    let _ = std::io::stdout().flush();
                }

                // ACK accepted data, or repeat the expected sequence number
                // if this segment was out of order.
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
                    window,
                    &[],
                )
                    .await?;
            }
        }
    }
}

async fn send_tcp_packet(
    tun: &Tun,
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    sequence_number: u32,
    acknowledgement_number: u32,
    syn: bool,
    ack: bool,
    window_size: u16,
    payload: &[u8],
) -> Result<(), Box<dyn Error>> {
    let total_len = IP_HEADER_LEN + TCP_HEADER_LEN + payload.len();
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

    packet[tcp_start..tcp_start + 2]
        .copy_from_slice(&source_port.to_be_bytes());
    packet[tcp_start + 2..tcp_start + 4]
        .copy_from_slice(&destination_port.to_be_bytes());
    packet[tcp_start + 4..tcp_start + 8]
        .copy_from_slice(&sequence_number.to_be_bytes());
    packet[tcp_start + 8..tcp_start + 12]
        .copy_from_slice(&acknowledgement_number.to_be_bytes());

    packet[tcp_start + 12] = 5 << 4;
    packet[tcp_start + 13] =
        (if syn { 0x02 } else { 0 }) | (if ack { 0x10 } else { 0 });

    packet[tcp_start + 14..tcp_start + 16]
        .copy_from_slice(&window_size.to_be_bytes());

    let payload_start = IP_HEADER_LEN + TCP_HEADER_LEN;
    packet[payload_start..].copy_from_slice(payload);

    let tcp_checksum =
        tcp_checksum_ipv4(source_ip, destination_ip, &packet[tcp_start..]);

    packet[tcp_start + 16..tcp_start + 18]
        .copy_from_slice(&tcp_checksum.to_be_bytes());

    println!(
        "Writing TCP packet {}:{} -> {}:{} | SYN={} ACK={} seq={} ack={}",
        source_ip,
        source_port,
        destination_ip,
        destination_port,
        syn,
        ack,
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

fn tcp_checksum_ipv4(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    tcp_segment: &[u8],
) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + tcp_segment.len());

    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.push(0);
    pseudo.push(TCP_PROTOCOL);
    pseudo.extend_from_slice(&(tcp_segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(tcp_segment);

    internet_checksum(&pseudo)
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