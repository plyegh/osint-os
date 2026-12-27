#!/bin/bash
# OSINT OS (role 9): stage the build-time payload that hook 0500-osint-os-install installs.
#
#   installer/stage-payload.sh <dest>
#
# Called by os/build.sh with dest = .../includes.chroot/opt/osint-os-payload. Produces:
#   <dest>/wheels/          osint_os wheel (built here, reproducibly) + every dependency wheel
#                           of locks/osint-os.txt and of each preinstalled tool's lock
#   <dest>/locks/           all hash locks (installed to /usr/share/osint-os/locks/)
#   <dest>/tools.lock.json  external tool pins (installed to /etc/osint-os/tools.lock.json)
#   <dest>/shims/           launcher shims for external tools (installer/tool-shims.py)
#   <dest>/catalog/         catalog.json + NOTICE.md (GPL-3.0 attribution)
#   <dest>/LICENSES/        our licence, and those of the catalog, the data and the wheels (installer/licences.py)
#   <dest>/docs/            {INSTALL,GUIDE}.{ko,en}.html out of docs/*.md (installer/docs-html.py)
#   <dest>/osint-os.req     hash pin of the osint_os wheel built here
#   <dest>/BUILDINFO        version, git commit + tree, source tree hash, app wheel sha256,
#                           SOURCE_DATE_EPOCH
#   <dest>/MANIFEST.sha256  sha256 of every file above (verified by the hook)
#
# Everything is staged from a `git archive` export of HEAD (uncommitted changes are ignored, with
# a warning), so a payload corresponds to exactly one commit. A payload staged elsewhere
# (PAYLOAD_DIR) must be checked against the trusted checkout with installer/verify-payload.sh
# before it is used: the in-hook MANIFEST check only proves self-consistency.
#
# Fail closed: every downloaded wheel must match a hash in its lock (pip --require-hashes and an
# independent re-check below); only binary wheels for CPython 3.14 / manylinux_2_28 of the
# image architecture (WHEEL_ARCH=x86_64|aarch64, default: the build host, like os/build.sh).
# Network: PyPI only (files.pythonhosted.org). Set PIP_INDEX_URL to use a mirror; hashes still
# apply. Needs python3 with the venv module on the build host.
set -euo pipefail
umask 022

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "${HERE}/.." && pwd)"
DEST="${1:?usage: stage-payload.sh <dest>}"
PYVER="${PYVER:-3.14}"
GLIBC_MINOR="${GLIBC_MINOR:-28}"   # wheels must run on glibc 2.${GLIBC_MINOR} (Kali has newer)
WHEEL_ARCH="${WHEEL_ARCH:-$(uname -m)}"
case "$WHEEL_ARCH" in x86_64|aarch64) ;; *) echo "stage-payload: unsupported WHEEL_ARCH=$WHEEL_ARCH" >&2; exit 1 ;; esac
PLATFORM="manylinux_2_${GLIBC_MINOR}_${WHEEL_ARCH}"
# pip does not expand --platform to older compatible manylinux tags: list them explicitly.
PLATFORM_ARGS=()
for ((m = GLIBC_MINOR; m >= 5; m--)); do PLATFORM_ARGS+=(--platform "manylinux_2_${m}_${WHEEL_ARCH}"); done
PLATFORM_ARGS+=(--platform "manylinux2014_${WHEEL_ARCH}")
[ "$WHEEL_ARCH" != x86_64 ] || PLATFORM_ARGS+=(--platform manylinux2010_x86_64 --platform manylinux1_x86_64)
PYTHON="${PYTHON:-python3}"

log() { printf '[stage-payload] %s\n' "$*" >&2; }
die() { printf '[stage-payload] ERROR: %s\n' "$*" >&2; exit 1; }

command -v "$PYTHON" >/dev/null || die "$PYTHON not found"
[ -f "$REPO/installer/locks/osint-os.txt" ] || die "installer/locks/osint-os.txt missing"

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH="$(git -C "$REPO" log -1 --format=%ct 2>/dev/null || echo 1704067200)"
fi
export SOURCE_DATE_EPOCH
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1 PYTHONHASHSEED=0 LC_ALL=C TZ=UTC

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---- source: one commit ---------------------------------------------------------------------
GIT_COMMIT=unknown GIT_TREE=unknown SOURCE_KIND=worktree
T="$REPO"
if git -C "$REPO" rev-parse --verify -q HEAD >/dev/null 2>&1; then
	GIT_COMMIT="$(git -C "$REPO" rev-parse HEAD)"
	GIT_TREE="$(git -C "$REPO" rev-parse 'HEAD^{tree}')"
	mkdir -p "$WORK/tree"
	git -C "$REPO" archive --format=tar HEAD | tar -x -C "$WORK/tree"
	T="$WORK/tree"
	SOURCE_KIND=git-archive
	if [ -n "$(git -C "$REPO" status --porcelain --untracked-files=no 2>/dev/null)" ]; then
		log "WARNING: uncommitted changes are NOT staged (payload = commit ${GIT_COMMIT})"
	fi
else
	log "WARNING: not a git checkout: staging the work tree (verify-payload.sh will refuse it)"
fi

# ---- 0. clean destination ------------------------------------------------------------------
case "$DEST" in /|"") die "refusing dest '$DEST'" ;; esac
rm -rf "$DEST"
mkdir -p "$DEST"/{wheels,locks,shims,catalog}
DEST="$(cd "$DEST" && pwd)"

# ---- 1. build tool venv with a hash-locked build backend -----------------------------------
log "creating build venv (setuptools from installer/locks/build.txt)"
"$PYTHON" -m venv "$WORK/venv"
BPIP=("$WORK/venv/bin/python" -I -m pip)
"${BPIP[@]}" install -q --no-cache-dir --require-hashes --only-binary :all: --no-deps \
	-r "$T/installer/locks/build.txt"

# ---- 2. build the osint_os wheel reproducibly (shared with verify-payload.sh) ---------------
log "building osint_os wheel (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})"
APPWHEEL="$("$HERE/build-app-wheel.sh" "$T" "$WORK/dist" "$WORK/venv/bin/python")"
SRCHASH="$(cat "$WORK/dist/SOURCE.sha256")"

# Studio static assets (role 12) must be inside the wheel when they exist in the tree.
if [ -d "$T/tools/osint_os/studio/static" ]; then
	want="$(cd "$T/tools" && find osint_os/studio/static -type f ! -name '.*' | wc -l)"
	have="$("$WORK/venv/bin/python" -I -c 'import sys,zipfile; print(sum(1 for n in zipfile.ZipFile(sys.argv[1]).namelist() if n.startswith("osint_os/studio/static/") and not n.endswith("/")))' "$APPWHEEL")"
	[ "$want" = "$have" ] || die "studio static assets missing from the wheel ($have of $want files)"
	log "studio static assets in wheel: $have files"
else
	log "WARNING: tools/osint_os/studio/static not present (role 12 GUI build not committed yet)"
fi
cp "$APPWHEEL" "$DEST/wheels/"
APPWHEEL="$DEST/wheels/$(basename "$APPWHEEL")"
APPVER="$("$WORK/venv/bin/python" -I -c 'import sys; print(sys.argv[1].rsplit("/",1)[-1].split("-")[1])' "$APPWHEEL")"
APPSHA="$(sha256sum "$APPWHEEL" | cut -d' ' -f1)"
printf 'osint-os==%s \\\n    --hash=sha256:%s\n' "$APPVER" "$APPSHA" > "$DEST/osint-os.req"
log "osint_os ${APPVER} sha256 ${APPSHA}"

# ---- 3. dependency wheels (hash-locked, binary only, target interpreter) ------------------
download_lock() { # <lock>
	log "downloading wheels for $(basename "$1")"
	"${BPIP[@]}" download -q --no-cache-dir --require-hashes --no-deps --only-binary :all: \
		--python-version "$PYVER" --implementation cp "${PLATFORM_ARGS[@]}" \
		-d "$DEST/wheels" -r "$1"
}
download_lock "$T/installer/locks/osint-os.txt"
mapfile -t preinstalled < <("$WORK/venv/bin/python" -I -c '
import json, re, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for t in d["tools"]:
    if t.get("preinstalled") and t.get("status") == "available":
        n = t["name"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", n):
            sys.exit("bad tool name")
        print(n)' "$T/installer/tools.lock.json")
for t in "${preinstalled[@]}"; do
	download_lock "$T/installer/locks/${t}.txt"
done

# Independent re-check: every staged dependency wheel's sha256 is pinned in one of the locks,
# and every pinned requirement of the staged locks has exactly one wheel.
"$WORK/venv/bin/python" -I - "$DEST/wheels" "$(basename "$APPWHEEL")" \
	"$T/installer/locks/osint-os.txt" "${preinstalled[@]/#/$T/installer/locks/}" <<'PY' || die "wheel hash re-check failed"
import hashlib, re, sys
from pathlib import Path
from pip._vendor.packaging.utils import canonicalize_name, parse_wheel_filename
from pip._vendor.packaging.version import Version
wheels, appwheel, *locks = sys.argv[1:]
locks = [l if l.endswith(".txt") else l + ".txt" for l in locks]
pinned, reqs = set(), set()
for lock in locks:
    for line in Path(lock).read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)", line)
        if m:
            reqs.add((canonicalize_name(m.group(1)), Version(m.group(2))))
        h = re.search(r"--hash=sha256:([0-9a-f]{64})", line)
        if h:
            pinned.add(h.group(1))
found = {}
for w in sorted(Path(wheels).iterdir()):
    if w.name == appwheel:
        continue
    if w.suffix != ".whl" or not w.is_file():
        sys.exit(f"non-wheel file staged: {w.name}")
    digest = hashlib.sha256(w.read_bytes()).hexdigest()
    if digest not in pinned:
        sys.exit(f"UNPINNED wheel {w.name} sha256={digest}")
    name, ver, _, _ = parse_wheel_filename(w.name)
    found.setdefault((name, ver), []).append(w.name)
missing = sorted(f"{n}=={v}" for n, v in reqs - set(found))
extra = sorted(f"{n}=={v}" for n, v in set(found) - reqs)
dupes = {f"{k[0]}=={k[1]}": v for k, v in found.items() if len(v) > 1}
if missing or extra or dupes:
    sys.exit(f"wheel set mismatch: missing={missing} extra={extra} duplicates={dupes}")
print(f"[stage-payload] {len(found)} dependency wheels verified against {len(pinned)} pinned hashes", file=sys.stderr)
PY

# ---- 4. locks, tool pins, shims, catalog, licences ----------------------------------------
# locks: the app's and those of every installable tool (not the CI/build-only locks)
cp "$T/installer/locks/osint-os.txt" "$DEST/locks/"
while IFS= read -r t; do
	cp "$T/installer/locks/${t}.txt" "$DEST/locks/"
done < <("$WORK/venv/bin/python" -I -c '
import json, re, sys
for t in json.load(open(sys.argv[1], encoding="utf-8"))["tools"]:
    if t.get("status") == "available" and t.get("kind") == "python":
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", t["name"]):
            sys.exit("bad tool name")
        print(t["name"])' "$T/installer/tools.lock.json")
cp "$T/installer/tools.lock.json" "$DEST/tools.lock.json"
# AI CLI npm locks (exact versions + sha512 integrity) used by /usr/lib/osint-os/ai/install-cli
mkdir -p "$DEST/ai-clis"
cp -r "$T/installer/locks/ai-clis/." "$DEST/ai-clis/"
# launcher shims, and our own programs around a library, which come from beside their module
shims="$("$WORK/venv/bin/python" -I "$T/installer/tool-shims.py" "$T")" || die "bad shims in tools.lock.json"
while read -r file src; do cp "$T/$src" "$DEST/shims/$file"; done <<<"$shims"
cp "$T/data/catalog/catalog.json" "$DEST/catalog/catalog.json"
cp "$T/data/catalog/NOTICE.md" "$DEST/catalog/NOTICE.md"
"$WORK/venv/bin/python" -I "$T/installer/licences.py" "$T" "$DEST/wheels" "$DEST/LICENSES" osint-os "${preinstalled[@]}" \
	|| die "licence texts are not complete"
"$WORK/venv/bin/python" -I "$T/installer/docs-html.py" "$T/docs" "$DEST/docs" || die "the guides cannot be converted"
"$WORK/venv/bin/python" -I -c 'import json,sys; json.load(open(sys.argv[1])); json.load(open(sys.argv[2]))' \
	"$DEST/catalog/catalog.json" "$DEST/tools.lock.json" || die "invalid JSON in payload"

{
	echo "version=$(cat "$T/VERSION" 2>/dev/null || echo "$APPVER")"
	echo "app_version=${APPVER}"
	echo "app_wheel=$(basename "$APPWHEEL")"
	echo "app_wheel_sha256=${APPSHA}"
	echo "git_commit=${GIT_COMMIT}"
	echo "git_tree=${GIT_TREE}"
	echo "source=${SOURCE_KIND}"
	echo "source_tree_sha256=${SRCHASH}"
	echo "source_date_epoch=${SOURCE_DATE_EPOCH}"
	echo "python=${PYVER} platform=${PLATFORM}"
	echo "preinstalled_tools=${preinstalled[*]}"
} > "$DEST/BUILDINFO"

# ---- 5. manifest of every staged file ------------------------------------------------------
find "$DEST" -type f -exec chmod 0644 {} +
find "$DEST" -type d -exec chmod 0755 {} +
( cd "$DEST" && find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum -- ) > "$DEST/MANIFEST.sha256"
log "staged $(wc -l < "$DEST/MANIFEST.sha256") files ($(du -sh "$DEST" | cut -f1)) into $DEST"
