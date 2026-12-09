#!/bin/bash
# OSINT OS (role 9): vulnerability audit of every hash-locked requirement file.
#
#   installer/audit-locks.sh [OUTDIR]
#
# Runs pip-audit twice per lock (PyPI advisory service, which also validates the pinned hashes,
# and OSV) and writes OUTDIR/<lock>.<service>.json. Exits non-zero if any lock has a known
# vulnerability (pip-audit has no severity filter; every finding is triaged by role 10 and
# either fixed, overridden in installer/requirements/<tool>.overrides.txt, or recorded in
# docs/security/exceptions.md with an expiry).
# No pip is invoked (--disable-pip): the locks are fully pinned and hashed, nothing is installed.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTDIR="${1:-}"
PIP_AUDIT="${PIP_AUDIT:-pip-audit}"
command -v "$PIP_AUDIT" >/dev/null || { echo "audit-locks: pip-audit not found (set PIP_AUDIT=)" >&2; exit 2; }
[ -n "$OUTDIR" ] && mkdir -p "$OUTDIR"

rc=0
errf="$(mktemp)"
trap 'rm -f "$errf"' EXIT
for lock in "$HERE"/locks/*.txt; do
	name="$(basename "$lock" .txt)"
	for svc in pypi osv; do
		args=(-r "$lock" --require-hashes --disable-pip --progress-spinner off -s "$svc")
		if [ -n "$OUTDIR" ]; then
			args+=(-f json -o "$OUTDIR/${name}.${svc}.json")
		fi
		if "$PIP_AUDIT" "${args[@]}" 2>"$errf"; then
			echo "audit-locks: ${name} (${svc}): no known vulnerabilities"
		else
			echo "audit-locks: ${name} (${svc}): FINDINGS" >&2
			grep -v 'only enforces hash presence' "$errf" >&2 || true
			[ -z "$OUTDIR" ] || cat "$OUTDIR/${name}.${svc}.json" >&2 || true
			rc=1
		fi
	done
done
exit "$rc"
