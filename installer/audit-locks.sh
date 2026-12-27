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
# Then asks OSV once more by Git repository (audit-git.py, OUTDIR/git.json): some advisories exist only there. Those fail
# only when there is a fixed release.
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
today="$(date -u +%F)"
# Reviewed no-fix findings (installer/audit-ignore.txt): exact id + package==version, until expiry.
IGN_ID=(); IGN_PKG=(); IGN_VER=()
while read -r id pkg ver exp _; do
	case "$id" in ''|'#'*) continue ;; esac
	if ! [[ "$id" =~ ^(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-[0-9]{4}-[0-9]{4,}|PYSEC-[0-9]{4}-[0-9]+)$ \
		&& "$pkg" =~ ^[a-z0-9][a-z0-9._-]*$ && "$ver" =~ ^[0-9][0-9A-Za-z.+!-]*$ \
		&& "$exp" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
		echo "audit-locks: malformed audit-ignore entry: $id" >&2; exit 2
	fi
	if [[ "$exp" < "$today" ]]; then
		echo "audit-locks: audit-ignore entry $id ($pkg $ver) EXPIRED on $exp: re-triage" >&2; rc=1; continue
	fi
	IGN_ID+=("$id"); IGN_PKG+=("$pkg"); IGN_VER+=("$ver")
done < "$HERE/audit-ignore.txt"

for lock in "$HERE"/locks/*.txt; do
	name="$(basename "$lock" .txt)"
	ign=()
	for i in "${!IGN_ID[@]}"; do
		# only for a lock that pins exactly that version (fixed-string match of "pkg==ver ")
		if grep -qiF -- "${IGN_PKG[$i]}==${IGN_VER[$i]} " "$lock"; then
			ign+=(--ignore-vuln "${IGN_ID[$i]}")
			echo "audit-locks: ${name}: ignoring reviewed no-fix ${IGN_ID[$i]} (${IGN_PKG[$i]} ${IGN_VER[$i]})"
		fi
	done
	for svc in pypi osv; do
		args=(-r "$lock" --require-hashes --disable-pip --progress-spinner off -s "$svc" ${ign[@]+"${ign[@]}"})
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
ign=()
for i in "${!IGN_ID[@]}"; do ign+=(--ignore "${IGN_ID[$i]} ${IGN_PKG[$i]} ${IGN_VER[$i]}"); done
"${PYTHON:-python3}" -I "$HERE/audit-git.py" ${OUTDIR:+--json "$OUTDIR/git.json"} ${ign[@]+"${ign[@]}"} "$HERE"/locks/*.txt || rc=1
exit "$rc"
