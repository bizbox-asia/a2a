#!/usr/bin/env bash
# Shared scrub for the git environment Git hands to hooks.
#
# Git exports GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE, ... to every hook it runs.
# If they survive into `cargo test`, the git-fixture tests stop operating on the
# temp repo they just created and act on the *outer* checkout instead. On the T19
# push that committed `init` over the branch being pushed and rewrote the main
# `.git/config` (`core.bare = true`, a fake `[user]` and `[remote "origin"]`).
#
# Source this file and call `scrub_git_hook_env`. It prints nothing; the caller
# decides whether to report what was removed.

A2A_GIT_HOOK_VARS=(
  GIT_DIR
  GIT_WORK_TREE
  GIT_INDEX_FILE
  GIT_COMMON_DIR
  GIT_PREFIX
  GIT_OBJECT_DIRECTORY
  GIT_ALTERNATE_OBJECT_DIRECTORIES
  GIT_NAMESPACE
)

# Unset every hook variable in the *current* shell and record the names that had a
# value in A2A_GIT_ENV_SCRUBBED (space-separated, empty when nothing was set).
#
# It must not be called through command substitution: `$(scrub_git_hook_env)`
# would run in a subshell and throw the unsets away, leaving the caller green
# while the leak survives - exactly the bug this module exists to prevent.
scrub_git_hook_env() {
  A2A_GIT_ENV_SCRUBBED=""
  local var
  for var in "${A2A_GIT_HOOK_VARS[@]}"; do
    # `${!var+x}` tests *presence*, not emptiness: Git really does export
    # GIT_PREFIX="" to hooks, and a stray exported-empty GIT_DIR= would otherwise
    # survive to make gate.sh's own checkout guard refuse for a confusing reason.
    if [ -n "${!var+x}" ]; then
      A2A_GIT_ENV_SCRUBBED="${A2A_GIT_ENV_SCRUBBED}${A2A_GIT_ENV_SCRUBBED:+ }$var"
      unset "$var"
    fi
  done
}

# `<NAME>=<value>` or `<NAME>=unset` per variable, for the regression test.
report_git_hook_env() {
  local var
  for var in "${A2A_GIT_HOOK_VARS[@]}"; do
    if [ -n "${!var+x}" ]; then
      printf '%s=%s\n' "$var" "${!var}"
    else
      printf '%s=unset\n' "$var"
    fi
  done
}
