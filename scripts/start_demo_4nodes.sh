#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${ROOT_DIR}/target/release/a2a"
if [[ ! -x "${BIN}" ]]; then
  BIN="${ROOT_DIR}/target/debug/a2a"
fi
if [[ ! -x "${BIN}" ]]; then
  echo "Binary not found. Run: cargo build --release" >&2
  exit 1
fi

echo "Starting 4 A2A nodes in MOCK mode using ${BIN}"
"${BIN}" serve --name agy-1 --mode mock --port 9101 --description "Antigravity Machine 1 (Frontend & Orchestrator)" &
PID1=$!
"${BIN}" serve --name agy-2 --mode mock --port 9102 --description "Antigravity Machine 2 (Backend & CI)" &
PID2=$!
"${BIN}" serve --name opencode-1 --mode mock --port 9103 --description "OpenCode Machine 1 (Code Review & Refactor)" &
PID3=$!
"${BIN}" serve --name opencode-2 --mode mock --port 9104 --description "OpenCode Machine 2 (Test Runner & Build)" &
PID4=$!

cleanup() {
  echo ""
  echo "Stopping all 4 A2A nodes..."
  kill "${PID1}" "${PID2}" "${PID3}" "${PID4}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

wait
