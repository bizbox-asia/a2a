#!/usr/bin/env bash
# Regression test for scripts/remote-cleanup.sh stop conditions.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/remote-cleanup.sh"

TMPDIR_TEST="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_TEST"' EXIT

git init --bare -q "$TMPDIR_TEST/remote.git"
git clone -q "$TMPDIR_TEST/remote.git" "$TMPDIR_TEST/work"
cd "$TMPDIR_TEST/work"
git config user.name "Test"
git config user.email "test@example.com"
mkdir -p src
printf 'fn main() {}\n' > src/main.rs
printf 'target/\n' > .gitignore
git add src/main.rs .gitignore
git commit -q -m "init"
git push -q origin HEAD

# 1. Clean synced repo: --dry-run preserves target, --apply removes it.
mkdir -p target/gate
printf 'artifact\n' > target/gate/dummy.bin
out="$(bash "$SCRIPT" --repo "$TMPDIR_TEST/work" target/gate)"
echo "$out" | grep -q "DRY-RUN would remove: target/gate"
test -f target/gate/dummy.bin

out_apply="$(bash "$SCRIPT" --repo "$TMPDIR_TEST/work" --apply target/gate)"
echo "$out_apply" | grep -q "REMOVED: target/gate"
test ! -e target/gate

# 2. Disallowed paths (src/main.rs, traversal, secrets) must be refused.
mkdir -p target/gate
if bash "$SCRIPT" --repo "$TMPDIR_TEST/work" src/main.rs 2>/dev/null; then
  echo "FAIL: accepted non-allowlisted src/main.rs" >&2
  exit 1
fi
if bash "$SCRIPT" --repo "$TMPDIR_TEST/work" ../outside 2>/dev/null; then
  echo "FAIL: accepted parent traversal" >&2
  exit 1
fi
test -f src/main.rs

# 3. Dirty working tree must trigger STOP condition.
printf '// dirty\n' >> src/main.rs
if bash "$SCRIPT" --repo "$TMPDIR_TEST/work" target/gate 2>/dev/null; then
  echo "FAIL: did not stop on dirty working tree" >&2
  exit 1
fi
git checkout -- src/main.rs

# 4. Unpushed commit must trigger STOP condition.
printf '// local only\n' >> src/main.rs
git add src/main.rs
git commit -q -m "unpushed"
if bash "$SCRIPT" --repo "$TMPDIR_TEST/work" target/gate 2>/dev/null; then
  echo "FAIL: did not stop on unpushed commit" >&2
  exit 1
fi

# 5. Tracked *.lock file (e.g. Cargo.lock) must NEVER be deleted even when clean & synced.
printf '# lock\n' > Cargo.lock
git add Cargo.lock
git commit -q -m "add Cargo.lock"
git push -q origin HEAD
if bash "$SCRIPT" --repo "$TMPDIR_TEST/work" --apply Cargo.lock 2>/dev/null; then
  echo "FAIL: deleted or accepted tracked Cargo.lock" >&2
  exit 1
fi
test -f Cargo.lock

echo "REMOTE-CLEANUP-TEST OK"
