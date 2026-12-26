#!/usr/bin/env bash
# Start the vulnerable demo app, scan it, then shut it down.
# Everything stays on 127.0.0.1 — nothing leaves your machine.
set -euo pipefail

PORT="${1:-8000}"
cd "$(dirname "$0")"

echo "Starting the demo target on http://127.0.0.1:${PORT} ..."
python3 -m targetapp --port "$PORT" >/dev/null 2>&1 &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT

# Wait for it to accept connections.
for _ in $(seq 1 20); do
  if python3 -c "import socket,sys; s=socket.socket(); \
     sys.exit(0) if s.connect_ex(('127.0.0.1',$PORT))==0 else sys.exit(1)"; then
    break
  fi
  sleep 0.2
done

echo "Scanning ..."
echo
python3 -m webvuln scan "http://127.0.0.1:${PORT}" --html report.html
echo
echo "An HTML report was written to report.html"
