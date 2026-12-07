#!/usr/bin/env bash
set -euo pipefail

# End-to-end multi-process demonstration of the Cellaris protocol architecture:
# Demo A: Local filesystem over Unix domain socket
# Demo B: Remote filesystem over TCP loopback
# Demo C: Pipelined concurrent operations with out-of-order completions

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="$ROOT_DIR/zig-out/bin"

if [[ ! -x "$BIN_DIR/ramfs-server" || ! -x "$BIN_DIR/ufsi-demo" ]]; then
    echo "Binaries not found. Building..."
    (cd "$ROOT_DIR" && zig build)
fi

TMP_SOCK="/tmp/cellaris-demo-$$.sock"
TCP_PORT=7171

cleanup() {
    echo ""
    echo "Cleaning up demo daemons..."
    kill "$SERVER_UNIX_PID" 2>/dev/null || true
    kill "$SERVER_TCP_PID" 2>/dev/null || true
    rm -f "$TMP_SOCK"
}
trap cleanup EXIT

echo "=== Starting RAMFS daemon over Unix domain socket ==="
"$BIN_DIR/ramfs-server" --listen "unix:$TMP_SOCK#1" --workers 4 &
SERVER_UNIX_PID=$!

echo "=== Starting RAMFS daemon over TCP loopback ==="
"$BIN_DIR/ramfs-server" --listen "tcp:127.0.0.1:$TCP_PORT#1" --workers 4 &
SERVER_TCP_PID=$!

# Give the servers a brief moment to bind and listen
sleep 0.2

echo ""
echo "######################################################################"
echo "# Demo A: Local Filesystem (Unix Domain Socket)"
echo "######################################################################"
"$BIN_DIR/ufsi-demo" --local "unix:$TMP_SOCK#1"

echo ""
echo "######################################################################"
echo "# Demo B: Remote Filesystem (TCP)"
echo "######################################################################"
"$BIN_DIR/ufsi-demo" --remote "tcp:127.0.0.1:$TCP_PORT#1"

echo ""
echo "######################################################################"
echo "# Demo C: Concurrent Out-of-Order Operations"
echo "######################################################################"
"$BIN_DIR/ufsi-demo" --concurrent "unix:$TMP_SOCK#1"

echo ""
echo "All demonstrations finished successfully."
