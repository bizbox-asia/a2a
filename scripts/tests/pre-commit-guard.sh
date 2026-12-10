#!/usr/bin/env bash
# Regression test for .githooks/pre-commit.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HOOK="$REPO_ROOT/.githooks/pre-commit"

if [ ! -f "$HOOK" ]; then
  echo "FAIL: missing $HOOK" >&2
  exit 1
fi

TMPDIR_TEST="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_TEST"' EXIT

cd "$TMPDIR_TEST"
git init -q
git config user.name "Test"
git config user.email "test@example.com"

# 1. Clean text file + Markdown Setext heading must pass.
cat > README.md <<'EOF'
Title
=======
Hello world
EOF
git add README.md
bash "$HOOK"
git reset -q

# 2. Conflict markers must be rejected.
cat > broken.rs <<'EOF'
fn main() {
<<<<<<< HEAD
    let a = 1;
=======
    let a = 2;
>>>>>>> other
}
EOF
git add broken.rs
if bash "$HOOK" 2>/dev/null; then
  echo "FAIL: pre-commit accepted conflict markers in broken.rs" >&2
  exit 1
fi
git reset -q
rm -f broken.rs

# 2b. Large (>100KB) file with conflict markers near top must NOT be bypassed by SIGPIPE.
{
  printf '<<<<<<< HEAD\nlet x = 1;\n=======\nlet x = 2;\n>>>>>>> other\n'
  for _ in $(seq 1 2500); do
    printf '0123456789abcdef0123456789abcdef0123456789abcdef\n'
  done
} > large_conflict.rs
git add large_conflict.rs
if bash "$HOOK" 2>/dev/null; then
  echo "FAIL: pre-commit accepted conflict markers in large (>100KB) file" >&2
  exit 1
fi
git reset -q
rm -f large_conflict.rs

# 2c. Binary file containing literal marker bytes must be skipped by grep -I.
printf '\x00\x01\x02<<<<<<< HEAD\n\x00\x03' > sample.bin
git add sample.bin
bash "$HOOK"
git reset -q
rm -f sample.bin

# 3. Forbidden / secret / generated paths must be rejected.
for bad in \
  "node.token" \
  "node.iroh.key" \
  "node.audit.jsonl" \
  "node.tasks.json" \
  "agents.local.json" \
  ".env" \
  "target/debug/a2a" \
  "bench/__pycache__/mod.pyc" \
  "website/tsconfig.tsbuildinfo"
do
  mkdir -p "$(dirname "$bad")"
  printf 'dummy\n' > "$bad"
  git add -f "$bad"
  if bash "$HOOK" 2>/dev/null; then
    echo "FAIL: pre-commit accepted forbidden path: $bad" >&2
    exit 1
  fi
  git reset -q
  rm -f "$bad"
done

echo "PRE-COMMIT-GUARD-TEST OK"
