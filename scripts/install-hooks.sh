#!/usr/bin/env sh
# Enable the repo's shared git hooks (.githooks/).
# Usage: scripts/install-hooks.sh
set -eu

cd "$(git rev-parse --show-toplevel)"

if [ ! -f .githooks/pre-push ] || [ ! -f .githooks/pre-commit ]; then
  echo ".githooks/pre-commit or .githooks/pre-push is missing; restore them before enabling hooks" >&2
  exit 1
fi

chmod +x .githooks/pre-commit .githooks/pre-push scripts/gate.sh
git config core.hooksPath .githooks

echo "hooks enabled: core.hooksPath=$(git config core.hooksPath)"
echo "pre-commit blocks conflict markers, secret files, and generated artifacts."
echo "pre-push runs scripts/gate.sh and blocks direct pushes to main."
echo "Escape hatch for an already-gated SHA: A2A_SKIP_PUSH_GATE=1"
