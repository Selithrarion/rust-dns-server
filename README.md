## rust dns server

a dns resolver study

### architecture:
- `tokio` for async i/o
- `dashmap` for lock-free concurrent rate limiting, replacing a slow `rwlock<hashmap>`
- `moka` for a concurrent async cache, replacing a `rwlock<lru>`
- `bytes` for packet handling
- rrl (response rate limiting) via a token bucket to mitigate dns amplification attacks
- prevent DOS with a jump limit for compression pointers
- optimized ad-blocker with domain reversal for fast subdomain matching

#### Benchmarks (local, `cargo run --release`)

**No cache (forwarding):**
*   Total requests: 100,000
*   QPS (Queries Per Second): **~390,000**

**With cache:**
*   Total requests: 100,000
*   QPS (Queries Per Second): **~700,000**

#### Benchmarks (dnsperf)

**Setup:**
used top-1m.csv from tranco
`Import-Csv -Path top-1m.csv -Header Rank,Domain | ForEach-Object { "$($_.Domain) A" } | Set-Content -Path domains.txt`  
and then `dos2unix domains.txt` (wsl)  
and then `dnsperf -s 127.0.0.1 -p 2053 -d domains.txt -c 100 -Q 100000`

**Test 1: Single Upstream (1.1.1.1)**
*   **Queries per second:** ~132
*   **Completed:** 99.6%
*   **Response Codes:** `NOERROR` 73.6%, `SERVFAIL` 26.3%
*   *Note: High `SERVFAIL` rate due to rate-limiting from the single upstream server.*

**Test 2: Multiple Upstreams (Cloudflare, Google, Quad9)**
*   **Queries per second:** **~162**
*   **Completed:** 99.6%
*   **Response Codes:** `NOERROR` 79.0%, `SERVFAIL` 20.9%
*   *Note: Distributing requests across multiple upstreams significantly reduced failures and increased overall throughput.*

### dev:
- `cargo run`  
or docker  
- `docker build -t dns-server .`  
- `docker run --rm -p 2053:2053/udp dns-server`  

request with nslookup or
- `cargo run --bin client`  