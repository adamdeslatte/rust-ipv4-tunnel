mod sending;

use futures::StreamExt;
use std::error::Error;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use tokio::io;
use tokio_util::codec::{FramedRead, LinesCodec};

use etherparse::IpNumber;
use std::sync::Arc;
use tokio_tun::Tun;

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

    let tun_clone = Arc::clone(&tun);

    let handle = tokio::spawn(async move {
        packet_listener(tun_clone).await.unwrap();
    });

    stdin_listener(tun).await?;

    Ok(())
}

async fn stdin_listener(tun: Arc<Tun>) -> Result<(), Box<dyn Error>> {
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

        // TODO: Do something with the input
    }

    Ok(())
}

async fn packet_listener(tun: Arc<Tun>) -> Result<(), Box<dyn Error>> {
    // Define a buffer of size 1500 bytes (maximum Ethernet frame size without CRC) to store received data.
    let mut buf = [0u8; 1500]; // Unlike tun_tap, tokio_tun strips out the top 3 bytes (checks IP for us itself)

    loop {
        let nbytes = tun.recv(&mut buf[..]).await?;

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
                        // TODO: Do something with the TCP packet!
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
