# Enterprise TCP Proxy
[![Test](https://github.com/Glonee/tcp-proxy/actions/workflows/go.yml/badge.svg)](https://github.com/Glonee/tcp-proxy/actions/workflows/go.yml)

A production-ready TCP proxy based on WebTransport, providing secure, high-performance tunneling of TCP connections over QUIC.

## Features

- **Modern Transport:** WebTransport over HTTP/3 (QUIC) for low latency, multiplexing, and 0-RTT.
- **Enterprise Ready:** Structured logging (`slog`), Prometheus metrics, and graceful shutdown.
- **Configuration:** Environment variable and file-based configuration using `viper`.
- **Automatic TLS:** Zero-config HTTPS with Let's Encrypt (`autocert`).
- **Cryptographic Auth:** Ed25519-signed, time-limited tokens for secure access.
- **CLI Client:** Robust client implementation using `cobra` for easy tunneling.
- **Observability:** Built-in metrics server for monitoring active connections, streams, and throughput.

## Project Structure

- `cmd/server`: The proxy server entry point.
- `cmd/client`: The proxy client CLI.
- `pkg/telemetry`: Logging and Prometheus metrics.
- `pkg/config`: Configuration management.
- `pkg/handler`: WebTransport and TCP stream handling logic.
- `pkg/secret`: Cryptographic signing and verification.

## Setup

### 1. Generate Keys

Generate unique Ed25519 keys for your deployment:

```bash
go generate ./pkg/secret/...
```

### 2. Build

Build both the server and client:

```bash
go build -o bin/server ./cmd/server
go build -o bin/client ./cmd/client
```

### 3. Run Server

The server requires a domain for ACME (Let's Encrypt).

```bash
DOMAIN=example.com PORT=443 METRICS_PORT=9090 ./bin/server
```

**Environment Variables:**
- `DOMAIN`: (Required) The domain name for TLS certificates.
- `PORT`: Server port (default: 443).
- `METRICS_PORT`: Prometheus metrics port (default: 9090).
- `LOG_LEVEL`: `debug`, `info`, `warn`, `error` (default: `info`).

### 4. Run Client

Generate a credential for a user:

```bash
go run pkg/secret/tool/certtool.go <username> <valid_days>
```

Connect the client to the server to expose a local service (e.g., `localhost:8080`) on a remote port:

```bash
./bin/client --server https://example.com --user <username> --target localhost:8080 --port 80
```

## Telemetry

The server exposes Prometheus metrics on `:9090/metrics`:
- `tcp_proxy_connections_active`: Gauge of active WebTransport sessions.
- `tcp_proxy_streams_active`: Gauge of active proxied TCP streams.
- `tcp_proxy_bytes_total`: Counter of bytes transferred (upload/download).

Health check is available at `https://example.com/health`.
