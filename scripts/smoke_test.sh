#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${ROOT_DIR}/target/release/a2a"
if [[ ! -x "${BIN}" ]]; then
  BIN="${ROOT_DIR}/target/debug/a2a"
fi
CFG="${ROOT_DIR}/agents.json"

"${BIN}" serve --name agy-1 --mode mock --port 9101 --description "Antigravity Machine 1" >/dev/null 2>&1 &
PID1=$!
"${BIN}" serve --name agy-2 --mode mock --port 9102 --description "Antigravity Machine 2" >/dev/null 2>&1 &
PID2=$!
"${BIN}" serve --name opencode-1 --mode mock --port 9103 --description "OpenCode Machine 1" >/dev/null 2>&1 &
PID3=$!
"${BIN}" serve --name opencode-2 --mode mock --port 9104 --description "OpenCode Machine 2" >/dev/null 2>&1 &
PID4=$!

cleanup() {
  kill "${PID1}" "${PID2}" "${PID3}" "${PID4}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Wait briefly for servers to bind
sleep 1

echo "=== 1. CLI ping (discover 4 nodes) ==="
"${BIN}" ping --config "${CFG}"

echo ""
echo "=== 2. CLI send all (parallel broadcast) ==="
"${BIN}" send all "Smoke test from orchestrator" --config "${CFG}"

echo ""
echo "=== 3. MCP stdio (initialize + tools/list + tools/call discover_agents) ==="
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"discover_agents","arguments":{}}}' \
  | "${BIN}" mcp --config "${CFG}"
