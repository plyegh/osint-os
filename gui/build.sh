#!/usr/bin/env bash
# Reproduce tools/osint_os/studio/static/ (committed, so the ISO build needs no Node).
# Requires Node >= 22.12 and network access to the npm registry (pinned by package-lock.json).
set -euo pipefail
cd "$(dirname "$0")"
npm ci --ignore-scripts --no-fund
npm audit --audit-level=low
npx --no-install vitest run
npx --no-install vite build
# reproducibility check: list the built files with their hashes
( cd ../tools/osint_os/studio/static && find . -type f -print0 | sort -z | xargs -0 sha256sum )
