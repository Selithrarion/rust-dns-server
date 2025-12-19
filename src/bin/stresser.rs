use clap::{Parser, ValueEnum};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:2053")]
    target: String,

    #[arg(short, long, default_value_t = 100)]
    clients: u32,

    #[arg(short, long, default_value_t = 100)]
    requests: u32,

    #[arg(short, long, value_enum, default_value_t = TestMode::Load)]
    mode: TestMode,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum TestMode {
    Load,
    Cache,
    PointerLoop,
}

fn build_query(id: u16, domain: &str) -> Vec<u8> {
    let mut packet = vec![
        (id >> 8) as u8,
        id as u8, // ID
        0x01,
        0x00, // Flags: Standard Query, Recursion Desired
        0x00,
        0x01, // Questions: 1
        0x00,
        0x00, // Answers: 0
        0x00,
        0x00, // Authority: 0
        0x00,
        0x00, // Additional: 0
    ];

    for part in domain.split('.') {
        packet.push(part.len() as u8);
        packet.extend_from_slice(part.as_bytes());
    }
    packet.push(0x00);

    packet.extend_from_slice(&[
        0x00, 0x01, // Type: A
        0x00, 0x01, // Class: IN
    ]);

    packet
}

fn build_pointer_loop_packet() -> Vec<u8> {
    vec![
        0xDE, 0xAD, // id
        0x01, 0x00, // flags
        0x00, 0x01, // 1 q
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // question
        0x03, 0x77, 0x77, 0x77, // "www"
        0xC0, 0x0C,
    ]
}

async fn run_client(target: SocketAddr, requests: u32, mode: TestMode, client_id: u32) {
    let socket = UdpSocket::bind("0.0.0.0:0").expect("Failed to bind client socket");
    socket.set_nonblocking(true).unwrap();
    let socket = Arc::new(tokio::net::UdpSocket::from_std(socket).unwrap());

    for i in 0..requests {
        let packet = match mode {
            TestMode::Load => {
                let domain = format!("test-{}-{}.com", client_id, i);
                build_query(i as u16, &domain)
            }
            TestMode::Cache => {
                let domain = "cache-test.com";
                build_query(i as u16, domain)
            }
            TestMode::PointerLoop => build_pointer_loop_packet(),
        };

        socket.send_to(&packet, target).await.unwrap();
    }
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let target: SocketAddr = args.target.parse().expect("Invalid target address");

    println!(
        "Starting stress test with {} clients, {} requests each, mode: '{}'",
        args.clients, args.requests, args.mode
    );
    println!("Target: {}", target);

    let start_time = Instant::now();
    let mut handles: Vec<JoinHandle<()>> = Vec::new();

    if args.mode == TestMode::PointerLoop {
        println!("Sending a single pointer loop packet...");
        let socket = UdpSocket::bind("0.0.0.0:0").expect("Failed to bind client socket");
        let packet = build_pointer_loop_packet();
        socket.send_to(&packet, target).expect("Failed to send");
        println!("Packet sent. Check server logs for 'Limit of 10 jumps exceeded'.");
        return;
    }

    for i in 0..args.clients {
        let handle = tokio::spawn(async move {
            run_client(target, args.requests, args.mode, i).await;
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.await.unwrap();
    }

    let duration = start_time.elapsed();
    let total_requests = args.clients * args.requests;
    let qps = total_requests as f64 / duration.as_secs_f64();

    println!("\n--- Test Finished ---");
    println!("Total requests: {}", total_requests);
    println!("Total time: {:?}", duration);
    println!("QPS (Queries Per Second): {:.2}", qps);
}
