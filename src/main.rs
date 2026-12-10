mod connection;
mod packet;
mod sending;

use connection::{ConnectionKey, TcpManager, TcpState};
use sending::SendEvent;
use packet::{retry_active_syn, retry_fin, send_tcp_packet};

use etherparse::IpNumber;
use futures::StreamExt;
use rand::RngCore;
use std::error::Error;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io;
use tokio_util::codec::{FramedRead, LinesCodec};
use tokio_tun::Tun;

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

        let payload_start = ip_header_len + tcph.slice().len();
        let payload = &buf[payload_start..nbytes];
        packet::handle_tcp(&tun, &manager, key, tcph, payload).await?;
    }
}
