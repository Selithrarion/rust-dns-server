use std::net::UdpSocket;
use std::time::Duration;

fn main() {
    let socket = UdpSocket::bind("0.0.0.0:0").expect("Failed to bind client socket");

    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("Failed to set read timeout");

    let packet: [u8; 28] = [
        0x12, 0x34, // ID: 0x1234 (4660)
        0x01, 0x00, // Flags: Standard Query, Recursion Desired
        0x00, 0x01, // Questions: 1
        0x00, 0x00, // Answers: 0
        0x00, 0x00, // Authority: 0
        0x00, 0x00, // Additional: 0
        //
        0x06, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, // [6]google
        0x03, 0x63, 0x6f, 0x6d, // [3]com
        0x00, // [0] End
        0x00, 0x01, // Type: A (Host Address)
        0x00, 0x01, // Class: IN (Internet)
    ];

    println!("Sending valid DNS packet to 127.0.0.1:2053...");
    socket
        .send_to(&packet, "127.0.0.1:2053")
        .expect("Failed to send");

    let mut buf = [0; 512];
    match socket.recv_from(&mut buf) {
        Ok((amt, _)) => {
            println!("Got response: {} bytes", amt);
            if amt > 4 {
                let ip = &buf[amt-4..amt];
                println!("IP received: {}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
            }
        },
        Err(e) => println!("No response from server: {}", e),
    }

}
