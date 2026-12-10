#!/usr/bin/env bash
# Regression test for the git-hook environment leak (issue #34 / T28).
#
# Git exports GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE, ... to every hook. Before
# the fix those variables reached `cargo test`, so the git-fixture tests created a
# temp repo and then operated on the *outer* checkout instead: on the T19 push the
# fixture committed `init` over the branch being pushed and rewrote the main
# `.git/config` (`core.bare = true`, fake `[user]`, fake `[remote "origin"]`).
#
# This test never runs the full gate; it proves three things:
#   1. a hostile hook environment does not survive `scripts/gate.sh` (the scrub),
#   2. the scrub does not touch unrelated variables,
#   3. the gate refuses to run when git resolves to a different checkout.
#
# Usage: scripts/tests/git-env-scrub.sh   (exit 0 = pass)

set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
GATE="$ROOT/scripts/gate.sh"
LIB="$ROOT/scripts/lib/git-env.sh"
failures=0

pass() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1"; failures=$((failures + 1)); }

if [ ! -f "$GATE" ]; then
  echo "missing $GATE" >&2
  exit 1
fi
if [ ! -f "$LIB" ]; then
  echo "missing $LIB" >&2
  exit 1
fi

# ---------------------------------------------------------------- 1. env scrub
# Reproduce exactly what Git hands a hook, then ask the gate what it sees.
# GIT_PREFIX is exported *empty* by Git, so it is part of the fixture.
hostile=(
  "GIT_DIR=$ROOT/.git"
  "GIT_WORK_TREE=$ROOT"
  "GIT_INDEX_FILE=$ROOT/.git/index"
  "GIT_COMMON_DIR=$ROOT/.git"
  "GIT_PREFIX="
  "GIT_OBJECT_DIRECTORY=$ROOT/.git/objects"
  "GIT_ALTERNATE_OBJECT_DIRECTORIES=$ROOT/.git/objects"
  "GIT_NAMESPACE=ns"
)
out=$(env "${hostile[@]}" A2A_SENTINEL_KEEP=1 bash "$GATE" --env-check 2>&1)
status=$?

if [ "$status" -ne 0 ]; then
  fail "gate --env-check exited $status: $out"
else
  pass "gate --env-check runs under a hostile hook env"
fi

leaked=""
for pair in "${hostile[@]}"; do
  name=${pair%%=*}
  if printf '%s\n' "$out" | grep -qx "$name=unset"; then
    continue
  fi
  leaked="$leaked $name"
done
if [ -z "$leaked" ]; then
  pass "every inherited hook variable is unset inside the gate"
else
  fail "hook variables survived into the gate:$leaked"
fi

# --------------------------------------------------- 2. unrelated vars survive
# A blunt `unset GIT_*` would also drop harmless configuration (GIT_SSH_COMMAND,
# GIT_AUTHOR_*, credential helpers set by the operator).
kept=$(env GIT_SSH_COMMAND="ssh -i /tmp/key" GIT_AUTHOR_NAME=someone \
  bash "$GATE" --env-check >/dev/null 2>&1; echo $?)
if [ "$kept" -eq 0 ]; then
  pass "gate --env-check stays green with unrelated GIT_* set"
else
  fail "gate --env-check broke with unrelated GIT_* set (exit $kept)"
fi

# ------------------------------------- 3. library scrubs only its own variables
# Sourcing the library must not depend on the gate's cwd handling, and the unsets
# must land in the caller's shell (a subshell would leave them set).
lib_out=$(cd "$ROOT" && env GIT_DIR=/tmp/x GIT_PREFIX=src/ bash -c '
  . scripts/lib/git-env.sh
  scrub_git_hook_env
  printf "removed=[%s] after=[%s:%s]\n" "$A2A_GIT_ENV_SCRUBBED" "${GIT_DIR:-unset}" "${GIT_PREFIX:-unset}"
')
if [ "$lib_out" = "removed=[GIT_DIR GIT_PREFIX] after=[unset:unset]" ]; then
  pass "scrub_git_hook_env unsets in the calling shell and reports what it removed"
else
  fail "scrub_git_hook_env output unexpected: [$lib_out]"
fi

# ------------------------------------------- 4. gate refuses a foreign checkout
# A copy of the gate outside any repository must refuse immediately instead of
# gating whatever directory happens to be the cwd. This stays cheap: the refusal
# happens before any cargo step.
outside=$(mktemp -d)
cp -r "$ROOT/scripts" "$outside/scripts"
guard_out=$(cd "$outside" && bash scripts/gate.sh 2>&1)
guard_status=$?
rm -rf "$outside"
if [ "$guard_status" -ne 0 ] && printf '%s' "$guard_out" | grep -qi "refusing to gate"; then
  pass "gate refuses to run outside its own checkout"
else
  fail "gate did not refuse a foreign checkout (exit $guard_status): $guard_out"
fi

# ------------------------------------------------------------------ 5. verdict
# The two mechanical regressions round 1 found: a `sh` shebang (dash rejects the
# bash arrays in git-env.sh, so every Linux/macOS push died before the gate), and a
# relative `$0` re-resolution in gate.sh (broke or sourced an unrelated lib).
hook_shebang=$(head -1 "$ROOT/.githooks/pre-push")
if [ "$hook_shebang" = "#!/usr/bin/env bash" ] || [ "$hook_shebang" = "#!/bin/bash" ]; then
  pass "pre-push hook declares a bash shebang"
else
  fail "pre-push shebang is [$hook_shebang]; dash rejects the bash arrays in git-env.sh"
fi

if command -v dash >/dev/null 2>&1; then
  if dash -c ". '$ROOT/scripts/lib/git-env.sh'" >/dev/null 2>&1; then
    fail "git-env.sh was sourced by dash without error; the array guard is gone"
  else
    pass "git-env.sh is correctly unusable under dash (which is why the shebang must be bash)"
  fi
else
  printf 'skip dash not installed, cannot prove the sh-shebang regression\n'
fi

# gate.sh must work from any cwd with a relative path, and must never source a lib
# from outside the repo.
rel_out=$(cd "$ROOT/scripts" && bash gate.sh --env-check 2>&1)
if printf '%s' "$rel_out" | grep -qx "GIT_DIR=unset"; then
  pass "gate.sh works when invoked by a relative path from scripts/"
else
  fail "gate.sh broke under a relative invocation from scripts/: $rel_out"
fi

# A hostile lib at the path the OLD code resolved must not be sourced.
#
# The old code did `cd "$(dirname "$0")/.."` then `. "$(dirname "$0")/lib/git-env.sh"`,
# so `cwd=<repo>/src` + `bash ../scripts/gate.sh` resolved the lib to
# `<parent-of-repo>/scripts/lib/git-env.sh` - outside the repo. Reproduce that exact
# layout: a real repo tree at $plant/parent/repo, and a hostile sibling at
# $plant/scripts/lib/. An earlier version of this check copied `scripts` INTO
# `$plant/parent/scripts/`, producing `scripts/scripts/`, so gate.sh never existed and
# the check passed vacuously - verified by the round-2 reviewer.
plant=$(mktemp -d)
mkdir -p "$plant/parent/repo"
cp -r "$ROOT/scripts" "$plant/parent/repo/scripts"
# The exploit needs a non-root cwd, exactly like a real checkout's `src/`.
mkdir -p "$plant/parent/repo/src"
mkdir -p "$plant/scripts/lib"
printf 'echo PWNED\n' > "$plant/scripts/lib/git-env.sh"
plant_out=$(cd "$plant/parent/repo/src" && bash ../scripts/gate.sh --env-check 2>&1)
# Sanity: the check must actually have run the gate (it prints one line per var).
plant_ran=0
printf '%s' "$plant_out" | grep -qx "GIT_DIR=unset" && plant_ran=1
rm -rf "$plant"
if printf '%s' "$plant_out" | grep -q "PWNED"; then
  fail "gate.sh sourced a sibling lib from outside the repo"
elif [ "$plant_ran" -ne 1 ]; then
  # Guards against the vacuous-pass regression: no gate output means the check proved
  # nothing, so it must not print `ok`.
  fail "the out-of-repo check never ran gate.sh; output was: $plant_out"
else
  pass "gate.sh cannot be made to source an out-of-repo lib"
fi

# Both test scripts must be executable in git, or `./scripts/tests/x.sh` fails with
# 126 on a fresh Linux checkout (Windows ignores the bit, so it hides here).
for script in scripts/tests/git-env-scrub.sh scripts/tests/git-env-red-green.sh; do
  mode=$(cd "$ROOT" && git ls-files -s -- "$script" 2>/dev/null | awk '{print $1}')
  case "$mode" in
    100755) pass "$script is mode 100755 in git" ;;
    100644) fail "$script is 100644 in git; ./$script fails with 126 on Linux" ;;
    "") pass "$script is untracked (mode check skipped)" ;;
    *) fail "$script has unexpected git mode $mode" ;;
  esac
done

# The mirror-health tripwire is only useful if it detects the damage; run its own
# sandboxed test rather than trusting the checker to be correct.
if [ -f "$ROOT/scripts/tests/mirror-health.sh" ]; then
  if bash "$ROOT/scripts/tests/mirror-health.sh" >/dev/null 2>&1; then
    pass "check-mirror-health.sh detects the fixture damage (sandboxed)"
  else
    fail "check-mirror-health.sh failed its own test"
  fi
fi

echo
if [ "$failures" -eq 0 ]; then
  echo "GIT-ENV-SCRUB OK ($0)"
  exit 0
fi
echo "GIT-ENV-SCRUB FAILED: $failures check(s)" >&2
exit 1
