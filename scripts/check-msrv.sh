#!/usr/bin/env bash
# Verify that Cargo.toml's declared `rust-version` (MSRV) is >= the highest
# `rust_version` required by any active locked dependency for the host target.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
cd "$ROOT"

if ! command -v rustc >/dev/null 2>&1 && [ -d "$HOME/.cargo/bin" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi

HOST=$(rustc -vV | awk '/^host:/ {print $2}')
if [ -z "$HOST" ]; then
  echo "check-msrv: failed to detect rustc host triple" >&2
  exit 1
fi

PY=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" --version >/dev/null 2>&1; then
    PY="$cand"
    break
  fi
done
if [ -z "$PY" ]; then
  echo "check-msrv: python3/python is required to parse cargo metadata JSON" >&2
  exit 1
fi

cargo metadata --format-version 1 --locked --filter-platform "$HOST" | "$PY" -c '
import json, sys

meta = json.load(sys.stdin)
pkgs = meta.get("packages", [])

def parse_ver(raw):
    parts = [int(p) for p in raw.strip().split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)

root = next((p for p in pkgs if p.get("name") == "a2a"), None)
if not root or not root.get("rust_version"):
    sys.stderr.write("check-msrv: Cargo.toml is missing package.rust-version\n")
    sys.exit(1)

declared_str = root["rust_version"]
declared = parse_ver(declared_str)

violations = []
max_dep = (0, 0, 0)
max_dep_str = "0.0.0"

for p in pkgs:
    rv = p.get("rust_version")
    if not rv or p.get("name") == "a2a":
        continue
    parsed = parse_ver(rv)
    if parsed > max_dep:
        max_dep = parsed
        max_dep_str = rv
    if parsed > declared:
        violations.append((parsed, p["name"], p["version"], rv))

if violations:
    violations.sort(reverse=True)
    sys.stderr.write(
        f"check-msrv: declared rust-version = {declared_str} is below locked dependency MSRV ({max_dep_str}):\n"
    )
    for _, name, ver, rv in violations[:10]:
        sys.stderr.write(f"  - {name} {ver} requires rust-version {rv}\n")
    sys.exit(1)

print(f"MSRV OK declared={declared_str} max_dep={max_dep_str}")
'
