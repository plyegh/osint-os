#!/bin/bash
# OSINT OS (role 9): build the osint_os wheel reproducibly. Shared by stage-payload.sh (which
# ships the wheel) and verify-payload.sh (which rebuilds it from the repo and compares hashes).
#
#   installer/build-app-wheel.sh <tree> <out-dir> <python>
#
# <tree>    a source tree containing tools/pyproject.toml, tools/osint_os/ and LICENSE
#           (normally a `git archive` export of one commit)
# <out-dir> receives exactly one osint_os-*.whl and SOURCE.sha256 (hash of the normalised input)
# <python>  an interpreter that has the hash-locked build backend (installer/locks/build.txt)
#
# Reproducibility: only the package files are copied (no tests, caches, egg-info or dotfiles),
# modes are normalised (dirs 0755, files 0644), every mtime is set to SOURCE_DATE_EPOCH (required),
# the wheel writer sorts entries and takes zip timestamps from SOURCE_DATE_EPOCH, and the build
# runs with a fixed locale, timezone, umask and hash seed. Same tree + same epoch + same backend
# = byte-identical wheel.
set -euo pipefail
umask 022

die() { printf '[build-app-wheel] ERROR: %s\n' "$*" >&2; exit 1; }

TREE="${1:?usage: build-app-wheel.sh <tree> <out-dir> <python>}"
OUT="${2:?usage: build-app-wheel.sh <tree> <out-dir> <python>}"
PY="${3:?usage: build-app-wheel.sh <tree> <out-dir> <python>}"
[[ "${SOURCE_DATE_EPOCH:-}" =~ ^[0-9]{1,12}$ ]] || die "SOURCE_DATE_EPOCH must be set (integer)"
[ -f "$TREE/tools/pyproject.toml" ] && [ -d "$TREE/tools/osint_os" ] || die "$TREE is not an OSINT OS tree"
export SOURCE_DATE_EPOCH PYTHONHASHSEED=0 LC_ALL=C TZ=UTC PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
SRC="$WORK/src"
mkdir -p "$SRC" "$OUT"

cp "$TREE/tools/pyproject.toml" "$SRC/"
( cd "$TREE/tools" && find osint_os \( -name __pycache__ -o -name '*.egg-info' -o -name '.*' \) -prune \
	-o -type f ! -name '*.pyc' -print0 ) | ( cd "$TREE/tools" && xargs -0 cp --parents -t "$SRC" )
[ -f "$TREE/LICENSE" ] && cp "$TREE/LICENSE" "$SRC/LICENSE"
[ -z "$(find "$SRC" ! -type f ! -type d -print -quit)" ] || die "non-regular files in the package source"
find "$SRC" -type d -exec chmod 0755 {} +
find "$SRC" -type f -exec chmod 0644 {} +
find "$SRC" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

# Hash of the normalised build input (paths + contents), recorded in BUILDINFO.
( cd "$SRC" && find . -type f -print0 | sort -z | xargs -0 sha256sum -- ) | sha256sum | cut -d' ' -f1 \
	> "$WORK/SOURCE.sha256"

rm -f "$OUT"/osint_os-*.whl
"$PY" -I -m pip wheel -q --no-cache-dir --no-deps --no-build-isolation -w "$OUT" "$SRC" >&2
mapfile -t built < <(find "$OUT" -maxdepth 1 -name 'osint_os-*.whl')
[ "${#built[@]}" -eq 1 ] || die "expected exactly one osint_os wheel, got ${#built[@]}"
cp "$WORK/SOURCE.sha256" "$OUT/SOURCE.sha256"
printf '%s\n' "${built[0]}"
