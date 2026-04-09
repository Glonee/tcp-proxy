#!/bin/bash
set -e

echo "Building TCP Proxy in Rust..."
cargo build --release

mkdir -p bin
cp target/release/server bin/
cp target/release/client bin/
cp target/release/certtool bin/

echo "Build complete. Binaries located in ./bin/"
