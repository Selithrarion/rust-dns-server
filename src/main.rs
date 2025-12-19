use bytes::Bytes;
use dashmap::DashMap;
use moka::future::Cache;
use rand::seq::SliceRandom;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const DNS_BUFFER_SIZE: usize = 1232;
const MAX_RPS: u32 = 10;
const CACHE_SIZE: usize = 20000;

const RRL_BUCKET_SIZE: u8 = 5;
const RRL_REFILL_RATE: f32 = 2.0;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
const UPSTREAM_DNS_SERVERS: &[&str] = &[
    "1.1.1.1:53", // Cloudflare
    "8.8.8.8:53", // Google
    "9.9.9.9:53", // Quad9
    "1.0.0.1:53", // Cloudflare Secondary
];
struct BytePacketBuffer {
    buf: [u8; DNS_BUFFER_SIZE],
    pos: usize,
}

impl BytePacketBuffer {
    fn new() -> BytePacketBuffer {
        BytePacketBuffer {
            buf: [0; DNS_BUFFER_SIZE],
            pos: 0,
        }
    }

    fn seek(&mut self, addr: usize) -> Result<(), &'static str> {
        if addr >= DNS_BUFFER_SIZE {
            return Err("End of buffer");
        }
        self.pos = addr;
        Ok(())
    }

    fn read_u8(&mut self) -> Result<u8, &'static str> {
        if self.pos >= DNS_BUFFER_SIZE {
            return Err("End of buffer");
        }
        let res = self.buf[self.pos];
        self.pos += 1;
        Ok(res)
    }

    fn read_u16(&mut self) -> Result<u16, &'static str> {
        let res = ((self.read_u8()? as u16) << 8) | (self.read_u8()? as u16);
        Ok(res)
    }

    fn read_qname(&mut self, outstr: &mut String) -> Result<(), &'static str> {
        let mut pos = self.pos;
        let mut jumped = false;
        let mut delimiter = "";
        let mut jumps_performed = 0;

        loop {
            if jumps_performed > 10 {
                return Err("Limit of 10 jumps exceeded");
            }

            let len = self.get(pos)?;

            if (len & 0xC0) == 0xC0 {
                if !jumped {
                    self.seek(pos + 2)?;
                }

                let b2 = self.get(pos + 1)? as u16;
                let offset = (((len as u16) ^ 0xC0) << 8) | b2;
                pos = offset as usize;
                jumped = true;
                jumps_performed += 1;
                continue;
            }

            pos += 1;

            if len == 0 {
                break;
            }

            outstr.push_str(delimiter);

            let str_buffer = self.get_range(pos, len as usize)?;
            outstr.push_str(&String::from_utf8_lossy(str_buffer).to_lowercase());

            delimiter = ".";
            pos += len as usize;
        }

        if !jumped {
            self.seek(pos)?;
        }

        Ok(())
    }

    fn get(&self, pos: usize) -> Result<u8, &'static str> {
        if pos >= DNS_BUFFER_SIZE {
            return Err("End of buffer");
        }
        Ok(self.buf[pos])
    }

    fn get_range(&self, start: usize, len: usize) -> Result<&[u8], &'static str> {
        if start + len > DNS_BUFFER_SIZE {
            return Err("End of buffer");
        }
        Ok(&self.buf[start..start + len])
    }
}
#[derive(Debug)]
struct DnsHeader {
    id: u16,

    recursion_desired: bool,
    truncated_message: bool,
    authoritative_answer: bool,
    opcode: u8,
    response: bool,

    rescode: u8,
    checking_disabled: bool,
    authed_data: bool,
    recursion_available: bool,

    questions: u16,
    answers: u16,
    authoritative_entries: u16,
    resource_entries: u16,
}

impl DnsHeader {
    fn new() -> DnsHeader {
        DnsHeader {
            id: 0,
            recursion_desired: false,
            truncated_message: false,
            authoritative_answer: false,
            opcode: 0,
            response: false,
            rescode: 0,
            checking_disabled: false,
            authed_data: false,
            recursion_available: false,
            questions: 0,
            answers: 0,
            authoritative_entries: 0,
            resource_entries: 0,
        }
    }

    fn read(&mut self, buffer: &mut BytePacketBuffer) -> Result<(), &'static str> {
        self.id = buffer.read_u16()?;

        let flags = buffer.read_u16()?;
        self.response = (flags >> 15) & 1 > 0;
        self.opcode = ((flags >> 11) & 0x0F) as u8;
        self.authoritative_answer = (flags >> 10) & 1 > 0;
        self.truncated_message = (flags >> 9) & 1 > 0;
        self.recursion_desired = (flags >> 8) & 1 > 0;

        self.recursion_available = (flags >> 7) & 1 > 0;
        self.authed_data = (flags >> 5) & 1 > 0;
        self.checking_disabled = (flags >> 4) & 1 > 0;
        self.rescode = (flags & 0x0F) as u8;

        self.questions = buffer.read_u16()?;
        self.answers = buffer.read_u16()?;
        self.authoritative_entries = buffer.read_u16()?;
        self.resource_entries = buffer.read_u16()?;

        Ok(())
    }

    fn set_rescode(&mut self, code: u8) {
        self.rescode = code;
    }

    fn to_bytes(&self) -> [u8; 12] {
        let mut bytes = [0u8; 12];
        bytes[0] = (self.id >> 8) as u8;
        bytes[1] = self.id as u8;

        let mut flags: u16 = 0;
        flags |= (self.response as u16) << 15;
        flags |= (self.recursion_available as u16) << 7;
        flags |= self.rescode as u16;

        bytes[2] = (flags >> 8) as u8;
        bytes[3] = flags as u8;
        bytes
    }
}

#[derive(Debug, Clone)]
enum QueryType {
    UNKNOWN(u16),
    A, // 1 - IPv4
}

#[derive(Debug, Clone)]
struct DnsQuestion {
    name: String,
    qtype: QueryType,
}

impl DnsQuestion {
    fn new(name: String, qtype: QueryType) -> DnsQuestion {
        DnsQuestion { name, qtype }
    }

    fn read(&mut self, buffer: &mut BytePacketBuffer) -> Result<(), &'static str> {
        buffer.read_qname(&mut self.name)?;
        let qtype_num = buffer.read_u16()?;
        let _ = buffer.read_u16()?; // class, 1

        self.qtype = match qtype_num {
            1 => QueryType::A,
            _ => QueryType::UNKNOWN(qtype_num),
        };

        Ok(())
    }
}

#[derive(Hash, Eq, PartialEq, Debug, Clone)]
struct CacheKey {
    name: String,
    qtype: u16,
}

#[derive(Clone)]
struct CacheEntry {
    packet: Vec<u8>,
    expires_at: Instant,
}

type CacheMap = Cache<CacheKey, CacheEntry>;
type RateLimitMap = Arc<DashMap<IpAddr, (u32, Instant)>>;
type RrlMap = Arc<DashMap<IpAddr, RrlState>>;
type Blocklist = Arc<HashSet<String>>;

#[derive(Clone)]
struct RrlState {
    tokens: f32,
    last_refill: Instant,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let blocklist_content = tokio::fs::read_to_string("blocklist.txt")
        .await
        .unwrap_or_else(|_| {
            println!("⚠️  Warning: blocklist.txt not found or could not be read. Adblocker will be inactive.");
            String::new()
        });

    let blocklist: Blocklist = Arc::new(
        blocklist_content
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
            .map(|line| line.split('.').rev().collect::<Vec<&str>>().join("."))
            .collect::<HashSet<String>>(),
    );
    println!(
        "[INFO] Adblocker initialized with {} domains",
        blocklist.len()
    );

    let socket = Arc::new(UdpSocket::bind("0.0.0.0:2053").await?);
    println!("[INFO] DNS Server listening on :2053");

    let cache: CacheMap = Cache::builder()
        .max_capacity(CACHE_SIZE as u64)
        .time_to_live(Duration::from_secs(300))
        .build();

    let limiter: RateLimitMap = Arc::new(DashMap::new());
    let rrl: RrlMap = Arc::new(DashMap::new());

    let mut buf = [0; DNS_BUFFER_SIZE];

    loop {
        let (amt, src) = socket.recv_from(&mut buf).await?;

        let packet_data = Bytes::copy_from_slice(&buf[..amt]);

        let socket_clone = socket.clone();
        let cache_clone = cache.clone();
        let limiter_clone = limiter.clone();
        let blocklist_clone = blocklist.clone();
        let rrl_clone = rrl.clone();

        tokio::spawn(async move {
            if let Err(e) = handle_query(
                socket_clone,
                packet_data,
                src,
                cache_clone,
                limiter_clone,
                blocklist_clone,
                rrl_clone,
            )
            .await
            {
                println!("Error handling query: {}", e);
            }
        });
    }
}
async fn check_rrl(rrl: RrlMap, client_ip: IpAddr) -> bool {
    let mut entry = rrl.entry(client_ip).or_insert_with(|| RrlState {
        tokens: RRL_BUCKET_SIZE as f32,
        last_refill: Instant::now(),
    });

    let state = entry.value_mut();

    let elapsed = state.last_refill.elapsed().as_secs_f32();
    state.tokens += elapsed * RRL_REFILL_RATE;
    state.last_refill = Instant::now();

    if state.tokens > RRL_BUCKET_SIZE as f32 {
        state.tokens = RRL_BUCKET_SIZE as f32;
    }

    if state.tokens >= 1.0 {
        state.tokens -= 1.0;
        true
    } else {
        false
    }
}

async fn check_rate_limiter(limiter: RateLimitMap, client_ip: IpAddr) -> bool {
    let mut entry = limiter.entry(client_ip).or_insert((0, Instant::now()));
    let (count, last_time) = entry.value_mut();

    if last_time.elapsed().as_secs() >= 1 {
        *count = 1;
        *last_time = Instant::now();
    } else {
        *count += 1;
        if *count > MAX_RPS {
            println!("[WARN] DROP: Rate limit exceeded for {}", client_ip);
            return false;
        }
    }
    true
}

async fn handle_adblock(
    socket: Arc<UdpSocket>,
    buffer: &mut BytePacketBuffer,
    amt: usize,
    src: SocketAddr,
    question_name: &str,
    blocklist: Blocklist,
) -> std::io::Result<bool> {
    let clean_name = question_name.trim_end_matches('.');
    let reversed_query = clean_name.split('.').rev().collect::<Vec<&str>>().join(".");

    for blocked_domain in blocklist.iter() {
        if reversed_query.starts_with(blocked_domain) {
            println!(
                "[INFO] BLOCKED: {} (Matched rule: {})",
                clean_name, blocked_domain
            );

            buffer.buf[2] |= 0x80; // QR = 1
            buffer.buf[3] |= 0x80; // RA = 1
            buffer.buf[7] = 0x01; // Answer RRs = 1

            let mut ptr = amt;

            buffer.buf[ptr..ptr + 12].copy_from_slice(&[
                0xC0, 0x0C, // Pointer to 12
                0x00, 0x01, // Type: A
                0x00, 0x01, // Class: IN
                0x00, 0x00, 0x00, 0x3C, // TTL: 60 seconds
                0x00, 0x04, // Data Length: 4 bytes
            ]);
            ptr += 12;
            buffer.buf[ptr..ptr + 4].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            ptr += 4;

            socket.send_to(&buffer.buf[..ptr], src).await?;
            println!("[INFO] Fake response sent for {}!", question_name);
            return Ok(true);
        }
    }

    Ok(false)
}

async fn handle_query(
    socket: Arc<UdpSocket>,
    packet_data: Bytes,
    src: SocketAddr,
    cache: CacheMap,
    limiter: RateLimitMap,
    blocklist: Blocklist,
    rrl: RrlMap,
) -> Result<(), Box<dyn std::error::Error>> {
    if !check_rate_limiter(limiter, src.ip()).await {
        return Ok(());
    }

    let mut buffer = BytePacketBuffer::new();
    buffer.buf[..packet_data.len()].copy_from_slice(&packet_data);

    let mut header = DnsHeader::new();
    header.read(&mut buffer)?;

    let mut question = DnsQuestion::new("".to_string(), QueryType::UNKNOWN(0));
    question.read(&mut buffer)?;

    println!("[INFO] Received query from {} for {}", src, question.name);

    if handle_adblock(
        socket.clone(),
        &mut buffer,
        packet_data.len(),
        src,
        &question.name,
        blocklist,
    )
    .await?
    {
        return Ok(());
    }

    let key = CacheKey {
        name: question.name.clone(),
        qtype: match question.qtype {
            QueryType::A => 1,
            QueryType::UNKNOWN(num) => num,
        },
    };

    if let Some(entry) = cache.get(&key).await {
        if entry.expires_at > Instant::now() {
            println!("[INFO] CACHE HIT: {}", key.name);
            let mut response_packet = entry.packet.clone();
            response_packet[0] = (header.id >> 8) as u8;
            response_packet[1] = (header.id & 0xFF) as u8;
            socket.send_to(&response_packet, src).await?;
            return Ok(());
        } else {
            println!("[INFO] CACHE EXPIRED (will be overwritten): {}", key.name);
        }
    }

    let upstream_server = *UPSTREAM_DNS_SERVERS
        .choose(&mut rand::thread_rng())
        .unwrap_or(&"1.1.1.1:53");

    println!(
        "[INFO] Forwarding to {} for {}...",
        upstream_server, question.name
    );
    let forward_socket = UdpSocket::bind("0.0.0.0:0").await?;
    forward_socket
        .send_to(&packet_data, upstream_server)
        .await?;

    let mut res_buffer = [0; DNS_BUFFER_SIZE];

    match timeout(UPSTREAM_TIMEOUT, forward_socket.recv_from(&mut res_buffer)).await {
        Ok(Ok((res_amt, _))) => {
            if !src.ip().is_loopback() && !check_rrl(rrl, src.ip()).await {
                println!(
                    "[WARN] RRL DROP: Dropping response to {} to prevent amplification.",
                    src.ip()
                );
                return Ok(());
            }

            println!("[INFO] Got {} bytes from {}", res_amt, upstream_server);
            let entry = CacheEntry {
                packet: res_buffer[..res_amt].to_vec(),
                expires_at: Instant::now() + Duration::from_secs(10),
            };
            cache.insert(key, entry).await;
            socket.send_to(&res_buffer[..res_amt], src).await?;
        }
        Ok(Err(e)) => {
            println!("[ERROR] Failed to receive from upstream: {}", e);
        }
        Err(_) => {
            println!(
                "[ERROR] Upstream server {} didn't reply in time.",
                upstream_server
            );
            header.response = true;
            header.set_rescode(2); // SERVFAIL
            let mut response_buf = BytePacketBuffer::new();
            response_buf.buf[..12].copy_from_slice(&header.to_bytes());
            socket.send_to(&response_buf.buf[..12], src).await?;
        }
    }

    Ok(())
}
