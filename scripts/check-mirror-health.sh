#!/usr/bin/env bash
# Detect the damage the pre-push hook env leak causes, without fixing anything.
#
# Background: before !26 merges, a branch whose .githooks/pre-push is the OLD version
# runs the gate with GIT_DIR exported, so `cargo test` git-fixture tests commit `init`
# over the branch and rewrite the mirror's .git/config. This script is a read-only
# tripwire for exactly that signature; it prints findings and exits non-zero, it never
# repairs, resets or stashes.
#
# Usage: scripts/check-mirror-health.sh [<repo-dir>]   default: this repo's root
set -uo pipefail

REPO=${1:-$(cd "$(dirname "$0")/.." && pwd -P)}
cd "$REPO" || { echo "cannot cd to $REPO" >&2; exit 2; }

problems=0
report() { printf '%-6s %s\n' "$1" "$2"; }

echo "repo: $REPO"
echo

# 1. core.bare — the fixture runs `git init` + commit against the outer repo and
#    leaves `core.bare = true`, which makes every worktree command fail with
#    "this operation must be run in a work tree".
bare=$(git config --local --get core.bare 2>/dev/null || echo unset)
if [ "$bare" = "true" ]; then
  report FAIL "core.bare=true — the mirror is unusable as a work tree"
  problems=$((problems + 1))
else
  report ok "core.bare=$bare"
fi

# 2. a fake identity. The fixture commits as `t <t@t>` or the issue's
#    `unit@example.invalid`; neither belongs in a real mirror's local config.
email=$(git config --local --get user.email 2>/dev/null || true)
name=$(git config --local --get user.name 2>/dev/null || true)
# The fixture writes both; either one with a fixture value is the signature, because a
# real mirror inherits identity from the global config and sets neither locally.
case "$email" in
  t@t|unit@example.invalid)
    report FAIL "local user.email=$email (fixture identity, remove it)"
    problems=$((problems + 1)) ;;
  "")
    case "$name" in
      t|Unit)
        report FAIL "local user.name=$name (fixture identity, remove it)"
        problems=$((problems + 1)) ;;
      "") report ok "no local user identity (inherits global)" ;;
      *) report note "local user.name=$name" ;;
    esac ;;
  *)
    report ok "local user.email=$email" ;;
esac

# 3. a fake remote. The fixture adds `origin -> https://git.example.com/acme/app.git`.
bad_remote=""
while IFS= read -r rname; do
  rurl=$(git config --local --get "remote.${rname}.url" 2>/dev/null || true)
  case "$rurl" in
    *git.example.com*|*acme/app*)
      bad_remote="${bad_remote}${bad_remote:+, }remote.${rname}=${rurl}" ;;
  esac
done < <(git config --local --name-only --get-regexp '^remote\..*\.url$' 2>/dev/null \
  | sed -E 's/^remote\.(.*)\.url$/\1/' || true)
if [ -n "$bad_remote" ]; then
  report FAIL "fixture remote present: $bad_remote"
  problems=$((problems + 1))
else
  report ok "no fake remote"
fi

# 4. a stray `init` commit: subject exactly `init`, authored by the fixture identity,
#    and deleting the whole tree in one commit is the signature.
head_subject=$(git log -1 --format=%s 2>/dev/null || echo '?')
head_author=$(git log -1 --format=%ae 2>/dev/null || echo '?')
if [ "$head_subject" = "init" ] && [ "$head_author" = "t@t" -o "$head_author" = "unit@example.invalid" ]; then
  report FAIL "HEAD is a fixture commit: $head_subject by $head_author ($(git rev-parse --short HEAD))"
  problems=$((problems + 1))
else
  report ok "HEAD $(git rev-parse --short HEAD 2>/dev/null) ${head_subject}"
fi

# 5. stray worktrees registered under a temp path (the fixture creates one). The main
#    worktree is excluded: a legitimate repo can live under a temp dir (a test run, a
#    CI checkout), so only *additional* worktrees are suspicious.
main_wt=$(git worktree list --porcelain 2>/dev/null | sed -n '1s/^worktree //p')
stray=$(git worktree list --porcelain 2>/dev/null | grep '^worktree ' \
  | sed 's/^worktree //' | grep -v "^${main_wt}$" \
  | grep -Ei '(^|/)(tmp|temp|Temp|TEMP)/' || true)
if [ -n "$stray" ]; then
  report FAIL "worktree registered under a temp path:"
  printf '       %s\n' $stray
  problems=$((problems + 1))
else
  report ok "no temp-path worktrees"
fi

# 6. a branch tip ahead of the remote by a commit that only deletes files is the
#    other signature of the fixture commit landing on a pushed branch.
if git rev-parse --abbrev-ref '@{u}' >/dev/null 2>&1; then
  ahead=$(git rev-list --count '@{u}..HEAD' 2>/dev/null || echo 0)
  if [ "$ahead" -gt 0 ]; then
    only_deletes=$(git diff --shortstat '@{u}..HEAD' 2>/dev/null || true)
    report note "$ahead commit(s) ahead of upstream; diff: ${only_deletes:-none}"
  fi
fi

echo
if [ "$problems" -eq 0 ]; then
  echo "MIRROR-HEALTH OK"
  exit 0
fi
echo "MIRROR-HEALTH FAILED: $problems problem(s). This script does not repair anything."
echo "Recovery (manual, after reading the output):"
echo "  git config --local core.bare false"
echo "  git config --local --unset user.name; git config --local --unset user.email"
echo "  git config --local --remove-section remote.origin     # only if it is the fake one"
echo "  git worktree remove --force <the temp path above>; git worktree prune"
echo "  git reset --mixed <last real commit>                   # keeps working-tree edits"
exit 1
