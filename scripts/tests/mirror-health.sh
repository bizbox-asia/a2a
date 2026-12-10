#!/usr/bin/env bash
# Proves check-mirror-health.sh actually detects the damage, using a throwaway repo
# that reproduces the exact fixture damage. Never touches a real repository.
set -uo pipefail
DIR=$(cd "$(dirname "$0")/../.." && pwd -P)
CHECK="$DIR/scripts/check-mirror-health.sh"
failures=0
pass() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1"; failures=$((failures + 1)); }

[ -f "$CHECK" ] || { echo "missing $CHECK" >&2; exit 1; }

sandbox=$(mktemp -d)
trap 'rm -rf "$sandbox"' EXIT
repo="$sandbox/repo"

# A healthy repo: real content, no fixture identity, no fake remote.
mkdir -p "$repo"
git -C "$repo" init -q
git -C "$repo" -c user.email=real@example.com -c user.name=Real \
  commit -q --allow-empty -m "real work"

if bash "$CHECK" "$repo" >/dev/null 2>&1; then
  pass "healthy repo reports OK"
else
  fail "healthy repo was reported as damaged"
fi

# Now reproduce the fixture damage exactly as the T19/T25 incidents did.
git -C "$repo" config core.bare true
git -C "$repo" config user.email unit@example.invalid
git -C "$repo" config user.name Unit
git -C "$repo" config remote.origin.url https://git.example.com/acme/app.git
out=$(bash "$CHECK" "$repo" 2>&1)
status=$?

if [ "$status" -ne 0 ]; then
  pass "damaged repo reports failure (exit $status)"
else
  fail "damaged repo was reported healthy"
fi

for needle in "core.bare=true" "unit@example.invalid" "git.example.com"; do
  if printf '%s' "$out" | grep -q "$needle"; then
    pass "detected: $needle"
  else
    fail "did not report: $needle"
  fi
done

# The script must be read-only: the damage it inspected is still there afterwards.
still_bare=$(git -C "$repo" config --local --get core.bare)
if [ "$still_bare" = "true" ]; then
  pass "the checker does not repair anything (core.bare untouched)"
else
  fail "the checker mutated the repo it was inspecting"
fi

# A fixture commit on HEAD must also be caught.
mkdir -p "$sandbox/fix2"
r2="$sandbox/fix2"
git -C "$r2" init -q
git -C "$r2" -c user.email=t@t -c user.name=t commit -q --allow-empty -m "init"
out2=$(bash "$CHECK" "$r2" 2>&1)
if printf '%s' "$out2" | grep -q "HEAD is a fixture commit"; then
  pass "detected: fixture commit on HEAD"
else
  fail "did not detect a fixture commit on HEAD"
fi

echo
if [ "$failures" -eq 0 ]; then
  echo "MIRROR-HEALTH-TEST OK"
  exit 0
fi
echo "MIRROR-HEALTH-TEST FAILED: $failures check(s)" >&2
exit 1
