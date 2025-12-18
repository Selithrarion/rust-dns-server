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

### dev:
- `cargo run`  
or docker  
- `docker build -t dns-server .`  
- `docker run --rm -p 2053:2053/udp dns-server`  

request with nslookup or
- `cargo run --bin client`  