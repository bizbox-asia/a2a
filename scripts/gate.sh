#!/usr/bin/env bash
# Mandatory gate before opening an MR / merging. Stops at the first error.
# Usage: scripts/gate.sh [--log FILE] [--env-check]
# Long builds on a remote node: run detached + poll the log (see docs/WORKFLOW.md §6.5).
set -euo pipefail

# Anchor to an absolute root exactly once. Resolving `dirname "$0"` a second time
# after the `cd` is wrong for a *relative* invocation (`bash scripts/gate.sh` from
# `scripts/` or `bash ../scripts/gate.sh` from `src/`): the second lookup is relative
# to the new cwd, so it either fails or sources an unrelated `scripts/lib/git-env.sh`
# from outside the repo. Everything below uses $ROOT.
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
cd "$ROOT"

# Git exports GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE/... to every hook, and leaving
# them set makes the git-fixture tests act on the *outer* checkout instead of the
# temp repo they created (T19: the push committed `init` over the branch and set
# core.bare=true + a fake remote in the main `.git/config`). Scrub them before
# anything resolves a repository; `--env-check` reports the result to the
# regression test in scripts/tests/git-env-scrub.sh.
# shellcheck source=lib/git-env.sh
. "$ROOT/scripts/lib/git-env.sh"
# Called without command substitution: the unsets must happen in this shell.
scrub_git_hook_env
if [ -n "$A2A_GIT_ENV_SCRUBBED" ]; then
  echo "==> scrubbed inherited git hook env: $A2A_GIT_ENV_SCRUBBED" >&2
fi

LOG=""
ALLOW_DIRTY=0
ENV_CHECK=0
while [ $# -gt 0 ]; do
  case "$1" in
    --log) LOG="${2:-gate.log}"; shift 2 ;;
    --allow-dirty) ALLOW_DIRTY=1; shift ;;
    --env-check) ENV_CHECK=1; shift ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [ "$ENV_CHECK" -eq 1 ]; then
  report_git_hook_env
  exit 0
fi

if [ -n "$LOG" ]; then
  exec > >(tee -a "$LOG") 2>&1
  echo "==> logging to $LOG"
fi

# Belt and braces: even after the scrub, refuse to gate a repository that is not
# the one this script lives in (a stray GIT_DIR or a symlinked checkout).
ROOT=$(pwd -P)
TOP=$(git rev-parse --show-toplevel 2>/dev/null || true)
if [ -z "$TOP" ]; then
  echo "not inside a git work tree; refusing to gate" >&2
  exit 1
fi
if [ "$(cd "$TOP" && pwd -P)" != "$ROOT" ]; then
  echo "git resolves to $TOP, not $ROOT; refusing to gate a different checkout" >&2
  exit 1
fi

SHA=$(git rev-parse --short HEAD)
DIRTY=$(git status --porcelain)
if [ -n "$DIRTY" ] && [ "$ALLOW_DIRTY" -ne 1 ]; then
  echo "worktree is dirty; commit/stash first (or pass --allow-dirty for a non-evidence run)" >&2
  exit 1
fi
if [ -n "$DIRTY" ]; then
  echo "WARNING: DIRTY worktree — this log is NOT valid merge evidence"
fi
echo "HEAD $SHA · $(uname -srm)"

echo "==> secret guard"
forbidden=$(git ls-files | grep -E '(^|/)(agents\.local\.json|\.env|id_rsa|id_ed25519|.*\.(token|iroh\.key|pem|p12))$' || true)
if [ -n "$forbidden" ]; then
  echo "forbidden tracked files:"; echo "$forbidden"; exit 1
fi
if git diff --cached -U0 | grep -Eq 'BEGIN (OPENSSH|RSA|EC|PGP) PRIVATE KEY|PRIVATE-TOKEN:'; then
  echo "secret material in staged diff"; exit 1
fi

run() {
  echo "==> $*"
  "$@"
}

run bash "$ROOT/scripts/check-msrv.sh"
run cargo fmt --all -- --check
run cargo clippy --all-targets --locked -- -D warnings
run cargo test --all-targets --locked
run cargo build --release --locked --target-dir target/gate

echo "GATE OK sha=$SHA"
