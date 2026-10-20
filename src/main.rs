mod sending;

use futures::StreamExt;
use rand::RngCore;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use tokio::io;
use tokio_util::codec::{FramedRead, LinesCodec};

use etherparse::IpNumber;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU16, Ordering};
use tokio_tun::Tun;

const TCP_PROTOCOL: u8 = 6;
const TCP_HEADER_LEN: usize = 20;
const IP_HEADER_LEN: usize = 20;
static NEXT_IP_ID: AtomicU16 = AtomicU16::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    SynReceived,
    Established,
}

#[derive(Debug, Clone)]
struct Connection {
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    client_isn: u32,
    server_isn: u32,
    state: TcpState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ConnectionKey {
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

#[derive(Default)]
struct TcpManager {
    listeners: HashSet<u16>,
    connections: HashMap<ConnectionKey, Connection>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let tun = Arc::new(
        match Tun::builder()
            .name("tun0")
            .tap(false)
            .packet_info(false)
            .up()
            .address(Ipv4Addr::new(10, 0, 0, 0))
            .destination(Ipv4Addr::new(10, 0, 0, 1)) // If this is the server, then the dest ip is the server ip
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

    let manager = Arc::new(Mutex::new(TcpManager::default()));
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

async fn stdin_listener(manager: Arc<Mutex<TcpManager>>) -> Result<(), Box<dyn Error>> {
    let mut stdin = FramedRead::new(io::stdin(), LinesCodec::new());

    loop {
        // Listen for new commands
        let mut input = stdin
            .next()
            .await
            .transpose()
            .unwrap()
            .unwrap_or("ERR".to_string());

        // Split the string into three args
        // let mut text: Vec<&str> = input.split('"').collect();
        let whitesplit: Vec<&str> = input.split_whitespace().collect();
        let mut args = [""; 3];

        args[..3.min(whitesplit.len())].copy_from_slice(&whitesplit[..3.min(whitesplit.len())]);

        let whitesplit_end = if whitesplit.len() > 2 {
            whitesplit[2..].join(" ")
        } else {
            "".into()
        };
        args[2] = whitesplit_end.as_str();

        match args[0].to_ascii_lowercase().as_str() {
            "a" | "accept" => {
                let port: u16 = match args[1].parse() {
                    Ok(port) if port > 0 => port,
                    _ => {
                        eprintln!("Usage: a <port>");
                        continue;
                    }
                };
                let mut state = manager.lock().map_err(|_| io::Error::new(io::ErrorKind::Other, "TCP manager lock poisined"))?;
                if state.listeners.insert(port) {
                    println!("Listening for TCP connections on port {}", port);
                } else {
                    eprintln!("Port {} already has a listener", port);
                }
            }
            "exit" => break,
            "" | "err" => continue,
            command => eprintln!("Unknown command: {}", command),
        }
    }

    Ok(())
}

async fn packet_listener(
    tun: Arc<Tun>,
    manager: Arc<Mutex<TcpManager>>
) -> Result<(), Box<dyn Error>> {
    // Define a buffer of size 1500 bytes (maximum Ethernet frame size without CRC) to store received data.
    let mut buf = [0u8; 1500]; // Unlike tun_tap, tokio_tun strips out the top 3 bytes (checks IP for us itself)

    loop {
        let nbytes = tun.recv(&mut buf[..]).await?;

        // ignore empty packets
        if nbytes == 0 {
            continue;
        }

        // The upper 4 bits of the first byte identify the IP version.
        let ip_version = buf[0] >> 4;

        match ip_version {
            6 => {
                // ipv6 is not supported
                continue;
            }
            4 => {
                // continue parsing ipv4 below
            }
            version => {
                eprintln!("Ignoring packet with unknown IP version: {}", version);
                continue;
            }
        }

        match etherparse::Ipv4HeaderSlice::from_slice(&buf[0..nbytes]) {
            Ok(iph) => {
                let src = iph.source_addr();
                let dst = iph.destination_addr();
                let proto = iph.protocol();

                match proto {
                    etherparse::IpNumber::ICMP => {
                        println!(
                            "Got a TCMP ping from {} to {}. The TUN interface is probably working.",
                            src, dst
                        );
                        continue;
                    }
                    etherparse::IpNumber::TCP => {
                        println!("Got a TCP packet from {} to {}. The TUN interface is probably working.", src, dst);
                    }
                    _ => continue,
                }

                match etherparse::TcpHeaderSlice::from_slice(&buf[iph.slice().len()..nbytes]) {
                    Ok(tcph) => {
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
                            ack_num
                        );

                        if tcph.syn() && !tcph.ack() {
                            let existing = {
                                let state = manager.lock().map_err(|_| io::Error::new(io::ErrorKind::Other, "TCP manager lock poisoned"))?;
                                state.connections.get(&key).cloned()
                            };

                            if let Some(connection) = existing {
                                if connection.state == TcpState::SynReceived
                                    && connection.client_isn == seq
                                {
                                    send_tcp_packet(
                                        &tun,
                                        local_ip,
                                        remote_ip,
                                        local_port,
                                        remote_port,
                                        connection.server_isn,
                                        connection.client_isn.wrapping_add(1),
                                        true,
                                        true,
                                        65535,
                                    ).await?;
                                }
                                continue;
                            }

                            let server_isn = rand::thread_rng().next_u32();
                            let connection = Connection {
                                local_ip,
                                local_port,
                                remote_ip,
                                remote_port,
                                client_isn: seq,
                                server_isn,
                                state: TcpState::SynReceived,
                            };
                            let listening = {
                                let mut state = manager.lock().map_err(|_| io::Error::new(io::ErrorKind::Other, "TCP manager lock poisoned"))?;
                                if state.listeners.contains(&local_port) {
                                    state.connections.insert(key, connection);
                                    true
                                } else {
                                    false
                                }
                            };

                            if listening {
                                println!("Received SYN from {}:{}; sending SYN-ACK", remote_ip, remote_port);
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
                                ).await?;
                            }
                        } else if tcph.ack() {
                            let established = {
                                let mut state = manager.lock().map_err(|_| io::Error::new(io::ErrorKind::Other, "TCP manager lock poisoned"))?;
                                match state.connections.get_mut(&key) {
                                    Some(connection)
                                        if connection.state == TcpState::SynReceived
                                            && ack_num == connection.server_isn.wrapping_add(1)
                                            && seq == connection.client_isn.wrapping_add(1) =>
                                    {
                                        connection.state = TcpState::Established;
                                        true
                                    }
                                    _ => false,
                                }
                            };
                            if established {
                                println!("Connection established: {}:{} <-> {}:{}",
                                    local_ip, local_port, remote_ip, remote_port);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("An error occurred while parsing TCP packet: {:?}", e);
                    }
                }
            }
            Err(e) => {
                eprintln!("An error occurred while parsing IP packet: {:?}", e);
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
) -> Result<(), Box<dyn Error>> {
    let total_len = IP_HEADER_LEN + TCP_HEADER_LEN;
    let mut packet = vec![0u8; total_len];

    // ipv4 header
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());

    let ip_id = NEXT_IP_ID.fetch_add(1, Ordering::Relaxed);
    packet[4..6].copy_from_slice(&ip_id.to_be_bytes());

    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64; // TTL
    packet[9] = TCP_PROTOCOL;

    packet[12..16].copy_from_slice(&source_ip.octets());
    packet[16..20].copy_from_slice(&destination_ip.octets());

    let ip_checksum = internet_checksum(&packet[..IP_HEADER_LEN]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    // TCP header
    let tcp_start = IP_HEADER_LEN;

    packet[tcp_start..tcp_start + 2].copy_from_slice(&source_port.to_be_bytes());
    packet[tcp_start + 2..tcp_start + 4].copy_from_slice(&destination_port.to_be_bytes());
    packet[tcp_start + 4..tcp_start + 8].copy_from_slice(&sequence_number.to_be_bytes());
    packet[tcp_start + 8..tcp_start + 12]
        .copy_from_slice(&acknowledgement_number.to_be_bytes());
    packet[tcp_start + 12] = 5 << 4;
    packet[tcp_start + 13] = (if syn { 0x02 } else { 0 }) | (if ack { 0x10 } else { 0 });
    packet[tcp_start + 14..tcp_start + 16].copy_from_slice(&window_size.to_be_bytes());

    let tcp_checksum = tcp_checksum_ipv4(source_ip, destination_ip, &packet[tcp_start..]);
    packet[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_checksum.to_be_bytes());

    // debugging for sending packet
    println!(
        "Writing TCP packet {}:{} -> {}:{} | SYN={} ACK={} seq={} ack={}",
        source_ip,
        source_port,
        destination_ip,
        destination_port,
        syn,
        ack,
        sequence_number,
        acknowledgement_number
    );

    let sent = tun.send(&packet).await?;

    if sent != packet.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!("Incomplete TUN packet write: {} of {} bytes", sent, packet.len()),
        ).into());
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