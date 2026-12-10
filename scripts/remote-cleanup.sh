#!/usr/bin/env bash
# Safe cleanup helper encoding docs/WORKFLOW.md §6.9 stop conditions.
# Defaults to --dry-run; pass --apply to actually delete allowlisted paths.
# Usage: scripts/remote-cleanup.sh [--repo <path>] [--apply] <rel-path>...
set -euo pipefail

REPO="."
APPLY=0
TARGETS=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo)
      shift
      if [ "$#" -eq 0 ]; then
        echo "remote-cleanup: --repo requires a path" >&2
        exit 2
      fi
      REPO="$1"
      ;;
    --apply)
      APPLY=1
      ;;
    --dry-run)
      APPLY=0
      ;;
    -h|--help)
      echo "Usage: scripts/remote-cleanup.sh [--repo <path>] [--dry-run|--apply] <rel-path>..."
      exit 0
      ;;
    --)
      shift
      while [ "$#" -gt 0 ]; do
        TARGETS+=("$1")
        shift
      done
      break
      ;;
    -*)
      echo "remote-cleanup: unknown option: $1" >&2
      exit 2
      ;;
    *)
      TARGETS+=("$1")
      ;;
  esac
  shift
done

if [ "${#TARGETS[@]}" -eq 0 ]; then
  echo "remote-cleanup: specify at least one allowlisted relative path to clean" >&2
  exit 2
fi

REPO_ROOT="$(git -C "$REPO" rev-parse --show-toplevel 2>/dev/null || true)"
if [ -z "$REPO_ROOT" ]; then
  echo "remote-cleanup: STOP — '$REPO' is not a git repository" >&2
  exit 1
fi

# Stop condition 1: working tree must be clean.
if [ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]; then
  echo "remote-cleanup: STOP — working tree is dirty in $REPO_ROOT" >&2
  exit 1
fi

# Stop condition 2: no unpushed local commits on any branch.
unpushed="$(git -C "$REPO_ROOT" log --branches --not --remotes --oneline 2>/dev/null || true)"
if [ -n "$unpushed" ]; then
  echo "remote-cleanup: STOP — unpushed local commits exist in $REPO_ROOT:" >&2
  echo "$unpushed" >&2
  exit 1
fi

is_allowlisted_target() {
  local rel="$1"
  # Reject empty, absolute, Windows drive paths, or parent traversal.
  case "$rel" in
    ""|/*|[A-Za-z]:*|*".."*|*"\\"*)
      return 1
      ;;
  esac
  case "$rel" in
    target|target/*|.a2a-worktrees/*|*.tmp|*.lock)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

for raw in "${TARGETS[@]}"; do
  rel="${raw#./}"
  if ! is_allowlisted_target "$rel"; then
    echo "remote-cleanup: STOP — target '$raw' is not in the safe cleanup allowlist (target, target/*, .a2a-worktrees/*, *.tmp, *.lock)" >&2
    exit 1
  fi
  if git -C "$REPO_ROOT" ls-files --error-unmatch -- "$rel" >/dev/null 2>&1; then
    echo "remote-cleanup: STOP — target '$raw' is tracked by Git" >&2
    exit 1
  fi
done

for raw in "${TARGETS[@]}"; do
  rel="${raw#./}"
  full="$REPO_ROOT/$rel"
  if [ ! -e "$full" ]; then
    echo "SKIP (absent): $rel"
    continue
  fi
  if [ "$APPLY" -eq 1 ]; then
    rm -rf "$full"
    echo "REMOVED: $rel"
  else
    echo "DRY-RUN would remove: $rel"
  fi
done
