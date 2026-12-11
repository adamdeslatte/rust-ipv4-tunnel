mod connection;
mod packet;
mod sending;

use futures::StreamExt;
use std::error::Error;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use tokio::io;
use tokio_util::codec::{FramedRead, LinesCodec};

use etherparse::IpNumber;
use rand::RngCore;
use std::sync::{Arc, Mutex};
use tokio_tun::Tun;

use connection::{close_connections, lock, ConnectionKey, SharedManager, TcpManager};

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
            .destination(STACK_IP) // If this is the server, then the dest ip is the server ip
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
        tun.mtu()?,
        tun.flags()?,
        tun.address()?,
        tun.destination()?,
        tun.broadcast()?,
        tun.netmask()?,
    );

    println!("---------------------");
    println!("ping 10.0.0.1 to test");
    println!("---------------------");

    let manager = Arc::new(Mutex::new(TcpManager::new()));
    let tun_clone = Arc::clone(&tun);
    let packet_manager = manager.clone();

    let mut handle =
        tokio::spawn(async move { packet_listener(tun_clone, packet_manager).await });

    // Keep the packet listener running while the command loop waits for closes.
    tokio::select! {
        result = stdin_listener(tun, manager) => {
            handle.abort();
            result?;
        }
        result = &mut handle => {
            if let Err(error) = result? {
                eprintln!("Packet listener stopped: {}", error);
                // Tokio cannot cancel an interactive stdin read during runtime shutdown.
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

/// Read commands while the packet listener handles incoming traffic.
async fn stdin_listener(
    tun: Arc<Tun>,
    manager: SharedManager,
) -> Result<(), Box<dyn Error>> {
    let mut stdin = FramedRead::new(io::stdin(), LinesCodec::new());

    while let Some(input) = stdin.next().await {
        let input = input?;
        // Split the string into three args. The rest of a send command is its data.
        let mut parts = input.splitn(3, char::is_whitespace);
        let command = parts.next().unwrap_or("").to_ascii_lowercase();
        let arg1 = parts.next().unwrap_or("").trim();
        let arg2 = parts.next().unwrap_or("").trim();

        match command.as_str() {
            "a" | "accept" => {
                let Ok(port) = arg1.parse::<u16>() else {
                    eprintln!("Usage: accept <port>");
                    continue;
                };
                if lock(&manager)?.register_listener(port) {
                    eprintln!("Listening for TCP connections on port {}", port);
                } else {
                    eprintln!("Port {} is already in use or invalid", port);
                }
            }
            "s" | "send" => {
                let Ok(socket_id) = arg1.parse() else {
                    eprintln!("Usage: send <socket_id> <data>");
                    continue;
                };
                if arg2.is_empty() {
                    eprintln!("Usage: send <socket_id> <data>");
                    continue;
                }
                let connection = lock(&manager)?.get_by_socket_id(socket_id);
                if let Some(connection) = connection {
                    if lock(&connection)?.queue_data(arg2.as_bytes()) {
                        continue;
                    }
                }
                eprintln!("Socket {} does not have an open send direction.", socket_id);
            }
            "c" | "connect" => {
                let (Ok(ip), Ok(port)) = (arg1.parse(), arg2.parse::<u16>()) else {
                    eprintln!("Usage: connect <IP> <port>");
                    continue;
                };
                if port == 0 {
                    eprintln!("Usage: connect <IP> <port>");
                    continue;
                }
                let isn = rand::thread_rng().next_u32();
                let connection = lock(&manager)?.create_active(STACK_IP, ip, port, isn);
                let Some(connection) = connection else {
                    eprintln!("No available local ports");
                    continue;
                };
                let key = lock(&connection)?.key;
                eprintln!("Connecting to {}:{} from port {}", ip, port, key.local_port);
                if let Err(error) = packet::start_handshake(&tun, &manager, &connection).await {
                    eprintln!("Failed to send SYN: {}", error);
                }
            }
            "close" => {
                let Ok(socket_id) = arg1.parse() else {
                    eprintln!("Usage: close <socket_id>");
                    continue;
                };
                let connection = lock(&manager)?.get_by_socket_id(socket_id);
                if let Some(connection) = connection {
                    if lock(&connection)?.queue_close() {
                        eprintln!("Closing socket {} after queued data.", socket_id);
                        continue;
                    }
                }
                eprintln!("Socket {} does not exist or is already closing.", socket_id);
            }
            "exit" => break,
            "" => continue,
            _ => eprintln!("Available commands: accept <port>, connect <IP> <port>, send <socket_id> <data>, close <socket_id>, exit"),
        }
    }

    close_connections(&manager).await?;
    Ok(())
}

/// Read IPv4 packets from the TUN interface and pass valid TCP segments to the connection.
async fn packet_listener(
    tun: Arc<Tun>,
    manager: SharedManager,
) -> std::io::Result<()> {
    // A TUN read contains an IP packet. Leave room for any IPv4 total length.
    let mut buf = vec![0u8; u16::MAX as usize];

    loop {
        let nbytes = tun.recv(&mut buf[..]).await?;
        if nbytes == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "TUN interface closed",
            ));
        }
        let bytes = &buf[..nbytes];
        let Ok(iph) = etherparse::Ipv4HeaderSlice::from_slice(bytes) else {
            continue;
        };
        let Some(tcp_bytes) = packet::ipv4_payload(&iph, bytes) else {
            continue;
        };
        let src = iph.source_addr();
        let dst = iph.destination_addr();

        match iph.protocol() {
            IpNumber::ICMP => {
                eprintln!(
                    "Got an ICMP ping from {} to {}. The TUN interface is probably working.",
                    src, dst
                );
                continue;
            }
            IpNumber::TCP => {}
            _ => continue,
        }

        let Some(tcph) = packet::tcp_header(src, dst, tcp_bytes) else {
            continue;
        };
        let key = ConnectionKey {
            local_ip: dst,
            local_port: tcph.destination_port(),
            remote_ip: src,
            remote_port: tcph.source_port(),
        };
        let payload = &tcp_bytes[tcph.slice().len()..];
        packet::handle_tcp(&tun, &manager, key, tcph, payload).await?;
    }
}
