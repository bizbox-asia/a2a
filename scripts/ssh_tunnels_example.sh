#!/usr/bin/env bash
# Sample SSH Port Forwarding from the main machine to the other 3 machines (no Tailscale/VPN needed).
# Replace user@host with your real machine addresses.
set -euo pipefail

ssh -N \
  -L 9102:127.0.0.1:9102 user@machine-agy-2 &
PID2=$!

ssh -N \
  -L 9103:127.0.0.1:9103 user@machine-opencode-1 &
PID3=$!

ssh -N \
  -L 9104:127.0.0.1:9104 user@machine-opencode-2 &
PID4=$!

cleanup() {
  kill "${PID2}" "${PID3}" "${PID4}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "SSH tunnels active on localhost:9102, 9103, 9104. Press Ctrl+C to close."
wait
