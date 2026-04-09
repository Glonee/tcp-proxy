# Enterprise TCP Proxy (Rust)

A production-ready TCP proxy based on WebTransport, providing secure, high-performance tunneling of TCP connections over QUIC.

## Features

- **Modern Transport:** WebTransport over HTTP/3 (QUIC) for low latency, multiplexing, and 0-RTT.
- **Enterprise Ready:** Structured logging (`tracing`), Prometheus metrics, and graceful shutdown.
- **Configuration:** Environment variable and CLI-based configuration using `clap`.
- **Automatic TLS:** Zero-config HTTPS (requires `cert.pem`/`key.pem` or generates self-signed).
- **Cryptographic Auth:** Ed25519-signed, time-limited tokens for secure access.
- **CLI Client:** Robust client implementation using `clap` for easy tunneling.
- **Observability:** Built-in metrics server for monitoring active connections, streams, and throughput.

## Build

Build all components:

```bash
cargo build --release
```

## Setup

### 1. Generate Keys

Generate unique Ed25519 keys (you can use the Go tool for now or use `certtool` if keys are already present).
The project expects `pub.pem` and `priv.pem` in PKCS#8 format.

### 2. Run Server

```bash
DOMAIN=example.com PORT=443 METRICS_PORT=9090 ./target/release/server
```

### 3. Run Client

Generate a credential:

```bash
./target/release/certtool <username> <valid_days> --priv-pem priv.pem
```

Connect to the server:

```bash
./target/release/client --server https://example.com --user <username> --target localhost:8080 --port 80
```
