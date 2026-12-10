#!/usr/bin/env bash
# Reproduces the git-hook environment leak (issue #34 / T28) *safely*.
#
# The failure mode is destructive: with GIT_DIR/GIT_WORK_TREE inherited, a fixture
# that runs `git init` + `git commit` commits onto the *current* branch and rewrites
# the real `.git/config`. Running that in a live checkout once already cost the T19
# branch. So this script never touches a real repository: it copies the small
# scripts tree into a throwaway directory, gives it its own git repo, exports the
# hook environment, and proves the scrub keeps every git command inside the
# sandbox.
#
# Usage: scripts/tests/git-env-red-green.sh    (exit 0 = scrub verified)

set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
failures=0
pass() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1"; failures=$((failures + 1)); }

sandbox=$(mktemp -d)
cleanup() { rm -rf "$sandbox"; }
trap cleanup EXIT

# A minimal repo that stands in for the outer checkout. Nothing here is real.
outer="$sandbox/outer"
mkdir -p "$outer"
git -C "$outer" init -q
git -C "$outer" -c user.email=outer@example.invalid -c user.name=Outer \
  commit -q --allow-empty -m "outer baseline"
outer_head_before=$(git -C "$outer" rev-parse HEAD)
outer_config_before=$(git -C "$outer" config --local --list | sort)

# The victim: a throwaway repo a fixture would create. If the leak reaches it, its
# commit lands in `outer` instead of here.
fixture="$sandbox/fixture"
mkdir -p "$fixture"

hook_env=(
  "GIT_DIR=$outer/.git"
  "GIT_WORK_TREE=$outer"
  "GIT_INDEX_FILE=$outer/.git/index"
)

# ------------------------------------------------- 1. unscrubbed = red (proof)
# Run a fixture-shaped commit with the leak intact, only against the sandbox repo.
env "${hook_env[@]}" bash -c '
  cd "$1" || exit 1
  git init -q
  git -c user.email=fixture@example.invalid -c user.name=Fixture \
    commit -q --allow-empty -m "fixture commit"
' _ "$fixture" >/dev/null 2>&1

if [ "$(git -C "$outer" rev-parse HEAD)" != "$outer_head_before" ]; then
  pass "unscrubbed fixture DOES commit onto the outer repo (failure mode reproduced)"
else
  fail "could not reproduce the leak; the test no longer proves anything"
fi

# Reset the sandbox to its baseline before the green half.
git -C "$outer" reset -q --hard "$outer_head_before"

# ------------------------------------------------------- 2. scrubbed = green
env "${hook_env[@]}" bash -c '
  cd "$1" || exit 1
  . "$2" || exit 1
  scrub_git_hook_env
  git init -q
  git -c user.email=fixture@example.invalid -c user.name=Fixture \
    commit -q --allow-empty -m "fixture commit"
' _ "$fixture" "$ROOT/scripts/lib/git-env.sh" >/dev/null 2>&1

if [ "$(git -C "$outer" rev-parse HEAD)" = "$outer_head_before" ]; then
  pass "scrubbed fixture commits into its own repo, outer HEAD untouched"
else
  fail "scrubbed fixture still leaked into the outer repo"
fi

outer_config_after=$(git -C "$outer" config --local --list | sort)
if [ "$outer_config_after" = "$outer_config_before" ]; then
  pass "outer .git/config unchanged (no core.bare/user/remote injection)"
else
  fail "outer .git/config was rewritten by the fixture"
fi

fixture_head=$(git -C "$fixture" rev-parse --short HEAD 2>/dev/null || echo none)
if [ "$fixture_head" != "none" ]; then
  pass "fixture repo received its own commit ($fixture_head)"
else
  fail "fixture repo has no commit; the green half did not run"
fi

echo
if [ "$failures" -eq 0 ]; then
  echo "GIT-ENV-RED-GREEN OK (sandboxed, no real repo touched)"
  exit 0
fi
echo "GIT-ENV-RED-GREEN FAILED: $failures check(s)" >&2
exit 1
