#!/bin/bash
# OSINT OS (role 9): regenerate the hash-locked requirement files in installer/locks/.
#
#   installer/update-locks.sh            # re-resolve every lock (picks up new upstream versions)
#   installer/update-locks.sh --check    # fail if a lock is stale w.r.t. its input (CI)
#
# Target = the image's interpreter: Kali python3 (CPython 3.14), x86_64, glibc >= 2.28 wheels.
# Only binary wheels are allowed (no sdist builds at install time => no arbitrary setup.py).
# After regenerating, run installer/audit-locks.sh and update installer/tools.lock.json
# (versions + "reviewed") before committing. docs/guidelines.md section 7.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "${HERE}/.." && pwd)"
UV="${UV:-$(command -v uv || echo "${HOME}/.local/bin/uv")}"
PYVER="${PYVER:-3.14}"
PLATFORM="${PLATFORM:-x86_64-manylinux_2_28}"
CHECK=0
[ "${1:-}" = "--check" ] && CHECK=1

[ -x "$UV" ] || { echo "update-locks: uv not found (set UV=)" >&2; exit 1; }

compile() { # <input> <output> [extra uv args...]
	local in="$1" out="$2"; shift 2
	"$UV" pip compile --quiet --python-version "$PYVER" --python-platform "$PLATFORM" \
		--generate-hashes --only-binary :all: --no-header --custom-compile-command "installer/update-locks.sh" \
		"$@" "$in" -o "$out"
}

cd "$REPO"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

targets=(osint-os build ci maigret opensquat carbon14 metadetective gitcolombo osint-codes osint-c2pa)
for t in "${targets[@]}"; do
	extra=()
	case "$t" in
		osint-os) in=tools/pyproject.toml ;;
		# CI env = app deps + dev tools, so tests run against exactly the shipped versions
		ci) in=tools/pyproject.toml; extra=(installer/requirements/ci.in) ;;
		*) in="installer/requirements/${t}.in" ;;
	esac
	[ -f "installer/requirements/${t}.overrides.txt" ] && extra+=(--override "installer/requirements/${t}.overrides.txt")
	[ -f "installer/requirements/${t}.excludes.txt" ] && extra+=(--excludes "installer/requirements/${t}.excludes.txt")
	if [ "$CHECK" -eq 1 ]; then
		# Resolve against the versions already pinned: stale = the input no longer agrees with the lock.
		cp "installer/locks/${t}.txt" "$tmp/${t}.txt"
		compile "$in" "$tmp/${t}.txt" "${extra[@]}"
		if ! diff -q "installer/locks/${t}.txt" "$tmp/${t}.txt" >/dev/null; then
			echo "update-locks: installer/locks/${t}.txt is stale (run installer/update-locks.sh)" >&2
			diff -u "installer/locks/${t}.txt" "$tmp/${t}.txt" | head -40 >&2 || true
			exit 1
		fi
	else
		compile "$in" "installer/locks/${t}.txt" --upgrade "${extra[@]}"
	fi
	echo "update-locks: ${t}: $(grep -c '==' "installer/locks/${t}.txt") pinned packages"
done
