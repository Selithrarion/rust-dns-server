FROM rust:1.91-slim-bookworm as builder

WORKDIR /usr/src/app
RUN mkdir src
RUN echo "fn main() {}" > src/main.rs

COPY ./Cargo.toml ./Cargo.toml
COPY ./Cargo.lock ./Cargo.lock

RUN cargo build --release

COPY ./src ./src
COPY ./blocklist.txt ./blocklist.txt

RUN touch src/main.rs && cargo build --release

FROM gcr.io/distroless/cc-debian12

WORKDIR /app

COPY --from=builder /usr/src/app/target/release/rust-dns-server /app/dns-server
COPY --from=builder /usr/src/app/blocklist.txt /app/blocklist.txt

EXPOSE 2053/udp

CMD ["./dns-server"]