#!/bin/bash
# OSINT OS (role 9): verify a pre-staged payload (PAYLOAD_DIR) against the trusted repository
# before os/build.sh copies it into the image (review M-8).
#
#   installer/verify-payload.sh <payload-dir> <repo>
#
# The payload may have been staged on another host; its MANIFEST, locks and osint-os.req only
# prove self-consistency. This script makes the *repository checkout* the trust root again:
#   1. the payload is self-consistent (MANIFEST.sha256 covers exactly the regular files present)
#   2. BUILDINFO git_commit == `git rev-parse HEAD` of <repo> and source=git-archive
#   3. every non-wheel file (locks/*, tools.lock.json, ai-clis/**, shims/*, catalog/*)
#      is byte-identical to its source in that commit, and nothing else is present
#   4. the osint_os wheel is rebuilt from the commit (installer/build-app-wheel.sh, same
#      SOURCE_DATE_EPOCH, hash-locked setuptools) and must be byte-identical to the staged wheel,
#      to BUILDINFO app_wheel_sha256 and to osint-os.req; the source tree hash must match too
#   5. every dependency wheel's sha256 is pinned in the commit's locks (osint-os.txt + the
#      preinstalled tools' locks), and every pinned requirement has exactly one wheel
#   6. LICENSES/* and docs/* are what the scripts of that commit make out of its files and these wheels
# Exit 0 only if all checks pass.
#
# The build backend (setuptools, installer/locks/build.txt) is installed with --require-hashes,
# from PyPI or, on network-restricted hosts, from BUILD_WHEELHOUSE=<dir> (offline; any source is
# fine because the hash comes from the trusted lock).
set -euo pipefail
umask 022

log() { printf '[verify-payload] %s\n' "$*" >&2; }
die() { printf '[verify-payload] FAIL: %s\n' "$*" >&2; exit 1; }

PAYLOAD="${1:?usage: verify-payload.sh <payload-dir> <repo>}"
REPO="${2:?usage: verify-payload.sh <payload-dir> <repo>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"
export LC_ALL=C TZ=UTC PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1 PYTHONHASHSEED=0

[ -d "$PAYLOAD" ] || die "$PAYLOAD is not a directory"
PAYLOAD="$(cd "$PAYLOAD" && pwd)"
[ -d "$REPO" ] || die "$REPO is not a directory"
REPO="$(cd "$REPO" && pwd)"
HEAD="$(git -C "$REPO" rev-parse --verify -q HEAD)" || die "$REPO is not a git checkout"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---- 1. self-consistency ---------------------------------------------------------------------
cd "$PAYLOAD"
[ -s MANIFEST.sha256 ] || die "MANIFEST.sha256 missing"
[ -z "$(find . ! -type f ! -type d -print -quit)" ] || die "non-regular files (symlinks, devices) in payload"
sha256sum --quiet --strict -c MANIFEST.sha256 >/dev/null || die "payload does not match its MANIFEST"
unlisted="$(comm -3 <(sed -E 's/^[0-9a-f]{64}  //' MANIFEST.sha256 | sort) \
	<(find . -type f ! -name MANIFEST.sha256 | sort))"
[ -z "$unlisted" ] || die "MANIFEST and payload differ: $unlisted"

# ---- 2. BUILDINFO (data, never sourced) --------------------------------------------------------
bi() { sed -n "s/^$1=//p" BUILDINFO | head -n 1; }
commit="$(bi git_commit)"; epoch="$(bi source_date_epoch)"; app_wheel="$(bi app_wheel)"
app_sha="$(bi app_wheel_sha256)"; src_sha="$(bi source_tree_sha256)"; source="$(bi source)"
[[ "$commit" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || die "BUILDINFO git_commit missing or invalid"
[ "$commit" = "$HEAD" ] || die "payload is from commit $commit, repo HEAD is $HEAD"
[ "$source" = git-archive ] || die "payload was not staged from a git archive (source=$source)"
[[ "$epoch" =~ ^[0-9]{1,12}$ ]] || die "bad source_date_epoch"
[[ "$app_wheel" =~ ^osint_os-[0-9A-Za-z.+]+-py3-none-any\.whl$ ]] || die "bad app_wheel"
[[ "$app_sha" =~ ^[0-9a-f]{64}$ ]] || die "bad app_wheel_sha256"
[[ "$src_sha" =~ ^[0-9a-f]{64}$ ]] || die "bad source_tree_sha256"
log "payload claims commit $commit"

# ---- 3. trusted tree = that commit -------------------------------------------------------------
T="$WORK/tree"
mkdir -p "$T"
git -C "$REPO" archive --format=tar "$HEAD" | tar -x -C "$T"
shims="$("$PYTHON" -I "$T/installer/tool-shims.py" "$T")" || die "bad shims in tools.lock.json"

src_of() { # payload-relative path -> trusted source path, or "" if not an allowed file
	case "$1" in
		./locks/*.txt)      echo "$T/installer/locks/${1#./locks/}" ;;
		./tools.lock.json)  echo "$T/installer/tools.lock.json" ;;
		./ai-clis/*)        echo "$T/installer/locks/ai-clis/${1#./ai-clis/}" ;;
		./shims/*.py)       awk -v f="${1#./shims/}" -v t="$T" '$1 == f { print t "/" $2 }' <<<"$shims" ;;
		./catalog/catalog.json) echo "$T/data/catalog/catalog.json" ;;
		./catalog/NOTICE.md)    echo "$T/data/catalog/NOTICE.md" ;;
		*) echo "" ;;
	esac
}
n=0
while IFS= read -r -d '' f; do
	case "$f" in ./MANIFEST.sha256 | ./BUILDINFO | ./osint-os.req | ./wheels/*.whl) continue ;;
		./LICENSES/* | ./docs/*) continue ;; esac      # step 6
	case "$f" in *..*) die "suspicious path $f" ;; esac
	src="$(src_of "$f")"
	[ -n "$src" ] || die "unexpected file in payload: $f"
	[ -f "$src" ] && [ ! -L "$src" ] || die "$f has no source in commit $HEAD"
	cmp -s -- "$f" "$src" || die "$f differs from ${src#"$T"/}"
	n=$((n + 1))
done < <(find . -type f -print0 | sort -z)
# completeness: everything the hook installs from these directories must be present
[ -f locks/osint-os.txt ] && [ -f tools.lock.json ] || die "app lock or tools.lock.json missing"
diff -rq "$T/installer/locks/ai-clis" ai-clis >/dev/null || die "ai-clis differs from the repo"
diff -q <(sed 's|^|./|; s| .*||' <<<"$shims" | sort) <(cd shims && find . -type f | sort) >/dev/null \
	|| die "shims set differs from the repo"
log "$n files byte-identical to commit ${HEAD:0:12}"

# ---- 4. rebuild the app wheel ------------------------------------------------------------------
log "creating build venv (hash-locked setuptools)"
"$PYTHON" -m venv "$WORK/venv"
pipargs=(--require-hashes --only-binary :all: --no-deps --no-cache-dir -r "$T/installer/locks/build.txt")
if [ -n "${BUILD_WHEELHOUSE:-}" ]; then
	pipargs+=(--no-index --find-links "$BUILD_WHEELHOUSE")
fi
"$WORK/venv/bin/python" -I -m pip install -q "${pipargs[@]}" || die "cannot install the build backend"
log "rebuilding osint_os from commit ${HEAD:0:12} (SOURCE_DATE_EPOCH=$epoch)"
wheel="$(SOURCE_DATE_EPOCH="$epoch" "$HERE/build-app-wheel.sh" "$T" "$WORK/dist" "$WORK/venv/bin/python")" \
	|| die "wheel rebuild failed"
[ "$(basename "$wheel")" = "$app_wheel" ] || die "rebuilt $(basename "$wheel"), payload has $app_wheel"
[ "$(cat "$WORK/dist/SOURCE.sha256")" = "$src_sha" ] || die "source_tree_sha256 mismatch"
want="$(sha256sum "$wheel" | cut -d' ' -f1)"
[ "$want" = "$app_sha" ] || die "BUILDINFO app_wheel_sha256 $app_sha != rebuilt $want"
[ -f "wheels/$app_wheel" ] || die "wheels/$app_wheel missing"
cmp -s "$wheel" "wheels/$app_wheel" || die "staged osint_os wheel differs from the rebuild"
grep -qx "    --hash=sha256:$want" osint-os.req || die "osint-os.req does not pin the rebuilt wheel"
app_ver="$(printf '%s' "$app_wheel" | cut -d- -f2)"
[ "$(head -n 1 osint-os.req)" = "osint-os==${app_ver} \\" ] && [ "$(wc -l < osint-os.req)" -eq 2 ] \
	|| die "osint-os.req is not exactly 'osint-os==${app_ver}' + one hash"
log "osint_os wheel reproduced: sha256 $want"

# ---- 5. dependency wheels against the trusted locks --------------------------------------------
"$WORK/venv/bin/python" -I - "$PAYLOAD/wheels" "$app_wheel" "$T/installer" <<'PY' || die "dependency wheel check failed"
import hashlib, json, re, sys
from pathlib import Path
from pip._vendor.packaging.utils import canonicalize_name, parse_wheel_filename
from pip._vendor.packaging.version import Version
wheels, appwheel, inst = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
names = ["osint-os"]
for t in json.loads((inst / "tools.lock.json").read_text(encoding="utf-8"))["tools"]:
    if t.get("preinstalled") and t.get("status") == "available":
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", t["name"]):
            sys.exit("bad tool name")
        names.append(t["name"])
pinned, reqs = set(), set()
for n in names:
    for line in (inst / "locks" / f"{n}.txt").read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)", line)
        if m:
            reqs.add((canonicalize_name(m.group(1)), Version(m.group(2))))
        h = re.search(r"--hash=sha256:([0-9a-f]{64})", line)
        if h:
            pinned.add(h.group(1))
found = {}
for w in sorted(wheels.iterdir()):
    if w.name == appwheel:
        continue
    if w.suffix != ".whl" or not w.is_file() or w.is_symlink():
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
print(f"[verify-payload] {len(found)} dependency wheels pinned by the repo locks", file=sys.stderr)
PY

# ---- 6. generated texts ------------------------------------------------------------------------
read -ra tools <<<"$(bi preinstalled_tools)"
for t in "${tools[@]}"; do [[ "$t" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]] || die "bad preinstalled_tools"; done
"$PYTHON" -I "$T/installer/licences.py" "$T" wheels "$WORK/LICENSES" osint-os "${tools[@]}" || die "cannot make the licence texts"
"$PYTHON" -I "$T/installer/docs-html.py" "$T/docs" "$WORK/docs" || die "cannot make the guides"
for d in LICENSES docs; do diff -rq "$WORK/$d" "$d" >&2 || die "$d differs from what the repo makes"; done

log "OK: payload matches commit $HEAD"
