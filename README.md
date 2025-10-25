# TCP-Proxy
[![codecov](https://codecov.io/gh/Glonee/tcp-proxy/graph/badge.svg?token=tGcibjrLmv)](https://codecov.io/gh/Glonee/tcp-proxy)
[![Test](https://github.com/Glonee/tcp-proxy/actions/workflows/go.yml/badge.svg)](https://github.com/Glonee/tcp-proxy/actions/workflows/go.yml)

This is a simple TCP proxy based on WebTransport, providing secure tunneling of TCP connections over QUIC.

## Features

- **WebTransport/QUIC** - Modern transport protocol with multiplexing and 0-RTT
- **Automatic TLS** - Let's Encrypt certificate provisioning via ACME
- **Ed25519 Authentication** - Cryptographically signed, time-limited credentials
- **Reverse Tunneling** - Expose local TCP services through the proxy server

## Setup

### 1. Generate Keys

Each deployment requires unique cryptographic keys. Generate them before building:

```bash
go generate ./...
```

This creates:
- `secret/priv.pem` - Private key (keep secure, never commit)
- `secret/pub.pem` - Public key (embedded in binary)

### 2. Build

```bash
go build -o tcp-proxy
```

The public key is embedded into the binary at build time. Each binary is cryptographically unique to its key pair.

### 3. Run Server

```bash
./tcp-proxy example.com
```

The server will:
- Listen on port 443
- Automatically obtain a Let's Encrypt certificate for the domain
- Accept authenticated WebTransport connections

## Authentication

### Generate User Credentials

Create time-limited credentials for users:

```bash
go run secret/tool/certtool.go <username> <valid_days>
```

Example:
```bash
go run secret/tool/certtool.go alice 30
```

This creates `alice.sig` - a cryptographically signed credential valid for 30 days.

### Distribute Credentials

Securely send the `.sig` file to the user. The credential is a bearer token that allows authentication.

### Client Usage

Clients authenticate by sending the signature in the `X-Request-Msg` header when establishing a WebTransport connection.

## Security

- **Ed25519 signatures** - Each credential is cryptographically signed and cannot be forged
- **Time-limited** - Credentials expire after the configured period
- **Per-deployment keys** - Each server instance has unique keys, providing isolation
- **TLS 1.3** - All transport is encrypted (mandatory in WebTransport)

**Important**: 
- Never commit `priv.pem` to version control
- The included PEM files are test fixtures only
- Always generate new keys for production deployments
- Protect `.sig` files - anyone with the file can authenticate until expiration