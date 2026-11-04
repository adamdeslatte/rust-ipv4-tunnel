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
use std::time::Duration;
use tokio::io;
use tokio::sync::mpsc;
use tokio_util::codec::{FramedRead, LinesCodec};
use tokio_tun::Tun;

const TCP_PROTOCOL: u8 = 6;
const TCP_HEADER_LEN: usize = 20;
const IP_HEADER_LEN: usize = 20;

static NEXT_IP_ID: AtomicU16 = AtomicU16::new(1);

const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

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
                return Err(e.into());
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

    stdin_listener(Arc::clone(&tun), manager).await?;

    Ok(())
}

async fn stdin_listener(
    tun: Arc<Tun>,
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

            "s" | "send" => {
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
                        .filter(|connection| {
                            connection.state == TcpState::Established
                        })
                        .and_then(|connection| connection.event_tx.clone())
                };

                match event_tx {
                    Some(tx) => {
                        if tx
                            .send(SendEvent::QueueData(
                                arg2.as_bytes().to_vec(),
                            ))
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
                        eprintln!(
                            "No established connection for socket {}",
                            socket_id
                        );
                    }
                }
            }

            "c" | "connect" => {
                let remote_ip: Ipv4Addr = match arg1.parse() {
                    Ok(ip) => ip,
                    Err(_) => {
                        eprintln!("Usage: connect <IP> <port>");
                        continue;
                    }
                };

                let remote_port: u16 = match arg2.parse() {
                    Ok(port) if port > 0 => port,
                    _ => {
                        eprintln!("Usage: connect <IP> <port>");
                        continue;
                    }
                };

                let local_isn = rand::thread_rng().next_u32();

                let key = {
                    let mut state = manager.lock().unwrap();

                    state.create_active(
                        STACK_IP,
                        remote_ip,
                        remote_port,
                        local_isn,
                    )
                };

                let Some(key) = key else {
                    eprintln!("No available local ports");
                    continue;
                };

                // Send the initial SYN packet.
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
                    eprintln!("Failed to send SYN: {}", e);
                    manager.lock().unwrap().remove_connection(&key);
                    continue;
                }

                println!(
                    "Connecting to {}:{} from port {}",
                    remote_ip, remote_port, key.local_port
                );

                tokio::spawn(retry_active_syn(
                    Arc::clone(&tun),
                    Arc::clone(&manager),
                    key,
                    local_isn,
                ));
            }

            "close" => {
                let socket_id: u32 = match arg1.parse() {
                    Ok(id) => id,
                    Err(_) => {
                        eprintln!("Usage: close <socket_id>");
                        continue;
                    }
                };

                let close_info = {
                    let mut state = manager.lock().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::Other,
                            "TCP manager lock poisoned",
                        )
                    })?;

                    state.get_by_socket_id_mut(socket_id).and_then(|connection| {
                        connection.begin_close().map(|fin_seq| {
                            (
                                connection.key,
                                fin_seq,
                                connection.rcv_nxt,
                                connection.advertised_receive_window(),
                            )
                        })
                    })
                };

                match close_info {
                    Some((key, fin_seq, ack_number, window)) => {
                        println!(
                            "Socket {} is sending FIN (sequence {}).",
                            socket_id, fin_seq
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
                            eprintln!(
                                "Failed to send FIN for socket {}: {}",
                                socket_id, e
                            );
                            continue;
                        }

                        tokio::spawn(retry_fin(
                            Arc::clone(&tun),
                            Arc::clone(&manager),
                            key,
                            fin_seq,
                        ));
                    }
                    None => {
                        eprintln!(
                            "Socket {} does not exist or cannot be closed in its current state.",
                            socket_id
                        );
                    }
                }
            }

            "exit" => {
                let close_list = {
                    let mut state = manager.lock().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::Other,
                            "TCP manager lock poisoned",
                        )
                    })?;

                    let socket_ids = state.active_socket_ids();
                    let mut close_list = Vec::new();

                    for socket_id in socket_ids {
                        if let Some(connection) =
                            state.get_by_socket_id_mut(socket_id)
                        {
                            if let Some(fin_seq) = connection.begin_close() {
                                close_list.push((
                                    socket_id,
                                    connection.key,
                                    fin_seq,
                                    connection.rcv_nxt,
                                    connection.advertised_receive_window(),
                                ));
                            }
                        }
                    }

                    close_list
                };

                if close_list.is_empty() {
                    println!("No connections need closing. Exiting.");
                    break;
                }

                println!(
                    "Initiating graceful closure for {} connection(s).",
                    close_list.len()
                );

                for (socket_id, key, fin_seq, ack_number, window) in close_list {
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
                        eprintln!(
                            "Failed to send FIN for socket {}: {}",
                            socket_id, e
                        );
                        continue;
                    }

                    tokio::spawn(retry_fin(
                        Arc::clone(&tun),
                        Arc::clone(&manager),
                        key,
                        fin_seq,
                    ));
                }

                // Give peers time to acknowledge our FIN and send their own.
                // The packet listener continues running during this wait.
                let deadline =
                    tokio::time::Instant::now() + Duration::from_secs(5);

                loop {
                    let all_finished = {
                        let state = manager.lock().map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::Other,
                                "TCP manager lock poisoned",
                            )
                        })?;

                        state.connections.values().all(|connection| {
                            matches!(
                                connection.state,
                                TcpState::Closed | TcpState::TimeWait
                            )
                        })
                    };

                    if all_finished
                        || tokio::time::Instant::now() >= deadline
                    {
                        break;
                    }

                    tokio::time::sleep(Duration::from_millis(100)).await;
                }

                {
                    let mut state = manager.lock().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::Other,
                            "TCP manager lock poisoned",
                        )
                    })?;

                    let remaining = state.connections.len();
                    state.cleanup_closed_connections();

                    if remaining > 0 {
                        println!(
                            "Shutdown wait finished. Some connections may not have completed the full TCP close handshake."
                        );
                    }
                }

                println!("Exiting.");
                break;
            }

            "" => continue,

            _ => {
                eprintln!("Unknown command: {}", command);
                eprintln!(
                    "Available commands: accept <port>, connect <IP> <port>, \
                     send <socket_id> <data>, close <socket_id>, exit"
                );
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
                eprintln!(
                    "Ignoring packet with unknown IP version: {}",
                    version
                );
                continue;
            }
        }

        let iph =
            match etherparse::Ipv4HeaderSlice::from_slice(&buf[..nbytes]) {
                Ok(header) => header,
                Err(e) => {
                    eprintln!(
                        "An error occurred while parsing IP packet: {:?}",
                        e
                    );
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
                println!("Got a TCP packet from {} to {}.", src, dst);
            }
            _ => continue,
        }

        let ip_header_len = iph.slice().len();

        let tcph = match etherparse::TcpHeaderSlice::from_slice(
            &buf[ip_header_len..nbytes],
        ) {
            Ok(header) => header,
            Err(e) => {
                eprintln!(
                    "An error occurred while parsing TCP packet: {:?}",
                    e
                );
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

            // Retransmit SYN-ACK if the client repeats its SYN.
            if let Some((connection_state, client_isn, server_isn)) = existing
            {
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
                        false,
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
                    false,
                    65535,
                    &[],
                )
                    .await?;
            }

            continue;
        }

        // Handle SYN-ACK for an active connection.
        if tcph.syn() && tcph.ack() {
            let handshake = {
                let mut state = manager.lock().unwrap();

                state.connections.get_mut(&key).and_then(|conn| {
                    if conn.receive_syn_ack(
                        seq,
                        ack_num,
                        tcph.window_size(),
                    ) {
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

            if let Some((new_connection, next_seq, next_ack, window)) =
                handshake
            {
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
                    start_connection_io(&tun, &manager, key)?;
                }
            }

            continue;
        }

        // Handle ACKs for pending, established, and closing connections.
        if tcph.ack() {
            let connection_info = {
                let mut state = manager.lock().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::Other,
                        "TCP manager lock poisoned",
                    )
                })?;

                let mut cleanup_needed = false;

                let info = state.connections.get_mut(&key).map(|connection| {
                    connection.peer_window = tcph.window_size();

                    let _fin_was_acknowledged =
                        connection.acknowledge_fin(ack_num);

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

            let Some((
                         connection_state,
                         client_isn,
                         server_isn,
                         event_tx,
                     )) = connection_info
            else {
                continue;
            };

            if connection_state == TcpState::SynReceived {
                let valid_ack = ack_num == server_isn.wrapping_add(1)
                    && seq == client_isn.wrapping_add(1);

                if !valid_ack {
                    continue;
                }

                start_connection_io(&tun, &manager, key)?;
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
                let mut state = manager.lock().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::Other,
                        "TCP manager lock poisoned",
                    )
                })?;

                state.connections.get_mut(&key).map(|connection| {
                    let delivered = connection.receive_data(seq, &payload);

                    if tcph.fin() {
                        let fin_sequence =
                            seq.wrapping_add(payload.len() as u32);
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

            if let Some((
                            delivered,
                            server_seq,
                            ack_number,
                            window,
                            fin_consumed,
                            new_state,
                        )) = receive_result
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
    }
}

fn start_connection_io(
    tun: &Arc<Tun>,
    manager: &Arc<Mutex<TcpManager>>,
    key: ConnectionKey,
) -> Result<(), io::Error> {
    let (event_tx, event_rx) = mpsc::channel(100);
    let (segment_tx, mut segment_rx) =
        mpsc::channel::<OutgoingSegment>(100);

    let (server_isn, peer_window, socket_id) = {
        let mut state = manager.lock().map_err(|_| {
            io::Error::new(
                io::ErrorKind::Other,
                "TCP manager lock poisoned",
            )
        })?;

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
        key.local_ip,
        key.local_port,
        key.remote_ip,
        key.remote_port,
        socket_id,
    );

    tokio::spawn(sender_task(
        send_state,
        event_rx,
        segment_tx,
    ));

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

                        if segment_end.wrapping_sub(connection.snd_nxt)
                            < (1u32 << 31)
                        {
                            connection.snd_nxt = segment_end;
                        }

                        (
                            connection.rcv_nxt,
                            connection.advertised_receive_window(),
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

    packet[tcp_start..tcp_start + 2]
        .copy_from_slice(&source_port.to_be_bytes());
    packet[tcp_start + 2..tcp_start + 4]
        .copy_from_slice(&destination_port.to_be_bytes());
    packet[tcp_start + 4..tcp_start + 8]
        .copy_from_slice(&sequence_number.to_be_bytes());
    packet[tcp_start + 8..tcp_start + 12]
        .copy_from_slice(&acknowledgement_number.to_be_bytes());

    packet[tcp_start + 12] = 5 << 4;
    packet[tcp_start + 13] = (if syn { 0x02 } else { 0 })
        | (if ack { 0x10 } else { 0 })
        | (if fin { 0x01 } else { 0 });

    packet[tcp_start + 14..tcp_start + 16]
        .copy_from_slice(&window_size.to_be_bytes());

    let payload_start = IP_HEADER_LEN + TCP_HEADER_LEN;
    packet[payload_start..].copy_from_slice(payload);

    let tcp_checksum =
        tcp_checksum_ipv4(source_ip, destination_ip, &packet[tcp_start..]);

    packet[tcp_start + 16..tcp_start + 18]
        .copy_from_slice(&tcp_checksum.to_be_bytes());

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

async fn retry_active_syn(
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

            state.connections.get(&key).is_some_and(|conn| {
                conn.state == TcpState::SynSent
                    && conn.server_isn == local_isn
            })
        };

        if !pending {
            return;
        }

        if attempt == MAX_RETRIES {
            let mut state = manager.lock().unwrap();

            if state.connections.get(&key).is_some_and(|conn| {
                conn.state == TcpState::SynSent
                    && conn.server_isn == local_isn
            }) {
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

async fn retry_fin(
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
                        TcpState::FinWait1
                            | TcpState::Closing
                            | TcpState::LastAck
                    );

                if fin_is_pending {
                    Some((
                        connection.rcv_nxt,
                        connection.advertised_receive_window(),
                    ))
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
                        TcpState::FinWait1
                            | TcpState::Closing
                            | TcpState::LastAck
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
