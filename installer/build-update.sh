#!/bin/bash
# OSINT OS (role 9): build the update bundle for installed systems (see installer/update/apply.sh).
#
#   installer/build-update.sh <from-commit> <out-dir>
#
# <from-commit> is the commit of the release being updated. Changed and new Python libraries of the app travel as
# their hash-locked wheels, for both architectures and the Python version of the image, and so does a tool that is new
# in the image. The locks of the other external tools may only have lost packages (apply.sh uninstalls them, without a
# network); more needs a new ISO, and so do changed locks of the AI CLIs. Changed build hooks, a changed kernel
# command line or removed packages need a reviewed migration: installer/update/migrations/<version>/ (README
# there; its debs.txt pins new Kali packages that travel in the bundle). A release that only changes the app and
# overlay files (a hotfix) needs none, and no network on the installed system.
# <from-commit> may be older than the release before: then the migrations of the releases in between are in the bundle
# too and run in their order (installer/update/join.py).
# Built from `git archive HEAD`: commit first. The result, osint-os-update-<version>.tar.gz, is
# reproducible (same commits = same bytes) and works on amd64 and arm64 (pure-Python wheel, tool wheels for
# both, packages without an architecture; others come from Kali).
# The guides and the licence texts (/usr/share/osint-os/{docs,LICENSES}) are in every bundle.
# Network: PyPI, and KALI_MIRROR for debs.txt. DEB_CACHE=<dir>: packages that are there already (Kali deletes old
# versions); the pinned hashes apply either way.
#
# Not signed yet: the project owner has to create the release key first. The place for it is the end of
# this script (detached signature of the archive, made offline) and the command in docs/INSTALL.md
# (gpgv against a key in /usr/share/osint-os/keys/, before unpacking).
set -euo pipefail
umask 022
export LC_ALL=C TZ=UTC PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1

readonly MAX_BUNDLE=60000000
KALI_MIRROR="${KALI_MIRROR:-https://kali.download/kali}"
die() { printf '[build-update] ERROR: %s\n' "$*" >&2; exit 1; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
FROM="$(git -C "$REPO" rev-parse --verify "${1:?usage: build-update.sh <from-commit> <out-dir>}^{commit}")"
OUT="${2:?usage: build-update.sh <from-commit> <out-dir>}"
HEAD="$(git -C "$REPO" rev-parse HEAD)"
SOURCE_DATE_EPOCH="$(git -C "$REPO" log -1 --format=%ct "$HEAD")"
export SOURCE_DATE_EPOCH
[ -z "$(git -C "$REPO" status --porcelain --untracked-files=no)" ] || die "commit your changes first"

same=(installer/locks/ai-clis installer/shims)
git -C "$REPO" diff --quiet "$FROM" "$HEAD" -- "${same[@]}" \
	|| die "the locks of the AI CLIs or the tool shims changed since $FROM: this release needs a new ISO"
OVERLAY=os/overlay/includes.chroot
version="$(git -C "$REPO" show "$HEAD:VERSION")" from_version="$(git -C "$REPO" show "$FROM:VERSION")"
[ "$version" != "$from_version" ] || die "VERSION is still $version"
[ "$(printf '%s\n' "$from_version" "$version" | sort -V | tail -n 1)" = "$version" ] || die "$version is older than $from_version"

# Build inputs that change an installed system in ways a file copy does not: somebody has to have
# read this exact state and written the migration for it.
MIG="installer/update/migrations/$version"
inputs=(os/overlay/hooks os/build.sh os/live-build-config.lock os/ahead-of-kali.lock os/overlay/includes.installer os/kali-config)
pkgs() { git -C "$REPO" show "$1:os/kali-config/variant-osint/package-lists/osint.list.chroot" \
	| sed -E 's/#.*//; s/[[:space:]]+$//' | grep -E '^[a-z0-9][a-z0-9.+-]*[a-z0-9+]$' | sort -u; }   # "name-" = do not install
only_packages_added() {
	# no "grep -q" at the end of a pipe: with pipefail an early exit turns "found" into "not found"
	[ -z "$(git -C "$REPO" diff --name-only "$FROM" "$HEAD" -- "${inputs[@]}" \
		| grep -vx 'os/kali-config/variant-osint/package-lists/osint.list.chroot')" ] \
		&& [ -z "$(comm -23 <(pkgs "$FROM") <(pkgs "$HEAD"))" ]
}
if git -C "$REPO" cat-file -e "$HEAD:$MIG/migrate.sh" 2>/dev/null; then
	now="$(git -C "$REPO" ls-tree -r "$HEAD" -- "${inputs[@]}" | sha256sum | cut -d' ' -f1)"
	[ "$(git -C "$REPO" show "$HEAD:$MIG/reviewed" 2>/dev/null)" = "$now" ] \
		|| die "build hooks or build settings changed after $MIG was written.
Read: git diff $FROM $HEAD -- ${inputs[*]}
Adapt migrate.sh and remove.txt, then put this into $MIG/reviewed: $now"
elif ! only_packages_added; then
	die "build hooks, build settings or removed packages since $FROM need a migration: $MIG (see ../README)"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/tree" "$WORK/from" "$OUT"
git -C "$REPO" archive "$HEAD" | tar -x -C "$WORK/tree"
git -C "$REPO" archive "$FROM" installer | tar -x -C "$WORK/from"
tools="$(python3 -I "$WORK/tree/installer/update/only-removals.py" "$WORK/from/installer" "$WORK/tree/installer")" \
	|| die "the external tools changed since $FROM: this release needs a new ISO"
smaller="$(sed -n '/^[^+]/p' <<<"$tools")" added="$(sed -n 's/^+//p' <<<"$tools")"
shims="$(python3 -I "$WORK/tree/installer/tool-shims.py" "$WORK/tree")" || die "bad shims in tools.lock.json"
name="osint-os-update-$version" B="$WORK/osint-os-update-$version"
mkdir -p "$B/rootfs" "$B/wheels" "$B/libraries" "$B/debs"

"${PYTHON:-python3}" -m venv "$WORK/venv"
"$WORK/venv/bin/python" -I -m pip install -q --no-cache-dir --require-hashes --only-binary :all: --no-deps \
	-r "$WORK/tree/installer/locks/build.txt"
wheel="$("$HERE/build-app-wheel.sh" "$WORK/tree" "$WORK/dist" "$WORK/venv/bin/python")"
cp "$wheel" "$B/"
cp "$WORK/tree/installer/update/apply.sh" "$B/"
cp "$WORK/from/installer/locks/osint-os.txt" "$B/osint-os.lock"      # what has to be installed before

# fetch <architecture> <requirements> <dir>: the wheels, for the Python of the image (tags as in stage-payload.sh)
fetch() {
	local m platforms=()
	for m in {28..5}; do platforms+=(--platform "manylinux_2_${m}_$1"); done
	platforms+=(--platform "manylinux2014_$1")
	[ "$1" != x86_64 ] || platforms+=(--platform manylinux2010_x86_64 --platform manylinux1_x86_64)
	"$WORK/venv/bin/python" -I -m pip download -q --no-cache-dir --require-hashes --no-deps --only-binary :all: \
		--python-version 3.14 --implementation cp "${platforms[@]}" -d "$3" -r "$2"
}
# libraries of the app that are new or changed, and the names of those that are gone
python3 -I "$WORK/tree/installer/update/libraries.py" changed "$B/osint-os.lock" "$WORK/tree/installer/locks/osint-os.txt" "$B"
if [ -s "$B/libraries.req" ]; then
	for arch in x86_64 aarch64; do fetch "$arch" "$B/libraries.req" "$B/libraries"; done
fi
python3 -I "$WORK/tree/installer/update/libraries.py" check "$B/libraries.req" "$B/libraries" || die "the libraries are not complete"
# new tools: the wheels of their lock
printf '%s' "${added:+$added$'\n'}" > "$B/new-tools.txt"
for t in $added; do
	for arch in x86_64 aarch64; do fetch "$arch" "$WORK/tree/installer/locks/$t.txt" "$B/wheels"; done
done

# packages: new entries of the image's list, and the reviewed list of removals
comm -13 <(pkgs "$FROM") <(pkgs "$HEAD") > "$B/packages.txt"
: > "$B/remove.txt"
# migrate.sh, remove.txt and debs.txt of every release after <from-commit>, as one of each
mkdir "$WORK/steps"
python3 -I "$WORK/tree/installer/update/join.py" "$WORK/tree/installer/update/migrations" "$from_version" "$version" "$WORK/steps" \
	|| die "the migrations after $from_version cannot be joined"
[ ! -f "$WORK/steps/remove.txt" ] || cp "$WORK/steps/remove.txt" "$B/"
[ ! -f "$WORK/steps/migrate.sh" ] || { bash -n "$WORK/steps/migrate.sh" && cp "$WORK/steps/migrate.sh" "$B/"; }
! grep -qvE '^(#|(remove|orphan|unused|keep|frees) [a-z0-9][a-z0-9.+-]+$)' "$B/remove.txt" || die "bad line in remove.txt"
gone="$(comm -23 <(comm -23 <(pkgs "$FROM") <(pkgs "$HEAD")) <(sed -nE 's/^(remove|unused|keep) //p' "$B/remove.txt" | sort -u))"
[ -z "$gone" ] || die "removed from the image but not in $MIG/remove.txt: ${gone//$'\n'/ }"
back="$(comm -12 <(pkgs "$HEAD") <(sed -nE 's/^(remove|unused|orphan) //p' "$B/remove.txt" | sort -u))"
[ -z "$back" ] || die "the image has them, but a migration removes them: ${back//$'\n'/ }"

# new packages that travel in the bundle: "<sha256> <path below the Kali mirror>"
if [ -f "$WORK/steps/debs.txt" ]; then
	while read -r sha path; do
		file="${path##*/}"
		[[ "$sha" =~ ^[0-9a-f]{64}$ && "$path" =~ ^pool/[A-Za-z0-9./+-]+/[a-z0-9.+-]+_[A-Za-z0-9.+~-]+_all\.deb$ && "$path" != *..* ]] \
			|| die "bad line in debs.txt: $path"
		grep -qxF "${file%%_*}" "$B/packages.txt" || die "${file%%_*} is in debs.txt, but it is not a new package"
		[ -z "$(find "$B/debs" -name "${file%%_*}_*")" ] || die "${file%%_*} is twice in debs.txt of the migrations"
		if [ -f "${DEB_CACHE:-}/$file" ]; then cp -- "$DEB_CACHE/$file" "$B/debs/$file"
		else curl -q -sS --fail --location --proto =https --proto-redir =https --max-filesize "$MAX_BUNDLE" \
			-o "$B/debs/$file" -- "$KALI_MIRROR/$path" || die "cannot download $file (another version by now?)"; fi
		echo "$sha  $B/debs/$file" | sha256sum --quiet --strict -c - || die "$file is not the pinned file"
	done < <(sed -E '/^(#|$)/d' "$WORK/steps/debs.txt")
fi

# changed system files: "<mode, or delete> <sha256 of the previous version or -> <path>"
: > "$B/rootfs.list"
# the files outside the overlay that the image has as they are
declare -A outside=([data/catalog/catalog.json]=usr/share/osint-os/catalog/catalog.json
	[data/catalog/NOTICE.md]=usr/share/osint-os/catalog/NOTICE.md
	[installer/locks/osint-os.txt]=usr/share/osint-os/locks/osint-os.txt
	[installer/tools.lock.json]=etc/osint-os/tools.lock.json)
for t in $smaller $added; do outside[installer/locks/$t.txt]=usr/share/osint-os/locks/$t.txt; done
while read -r file path; do outside[$path]=usr/lib/osint-os/tool-shims/$file; done <<<"$shims"
while IFS= read -r -d '' path; do
	rel="${path#"$OVERLAY"/}"
	rel="${outside[$path]:-$rel}"
	[[ "$rel" =~ ^(etc|usr)/[A-Za-z0-9._/@+-]+$ ]] || die "unexpected overlay path: $rel"
	if ! git -C "$REPO" cat-file -e "$HEAD:$path" 2>/dev/null; then
		printf 'delete %s %s\n' "$(git -C "$REPO" show "$FROM:$path" | sha256sum | cut -d' ' -f1)" "$rel" >> "$B/rootfs.list"
		continue
	fi
	mode=0644
	[[ "$rel" != etc/sudoers.d/* ]] || mode=0440
	[[ "$rel" == */tool-shims/* ]] || [ "$(git -C "$REPO" ls-tree "$HEAD" -- "$path" | cut -c1-6)" != 100755 ] || mode=0755
	old=-
	if git -C "$REPO" cat-file -e "$FROM:$path" 2>/dev/null; then
		old="$(git -C "$REPO" show "$FROM:$path" | sha256sum | cut -d' ' -f1)"
	fi
	# new scripts: live-build sets modes in hook 0900, so a missing x bit in git is easy to overlook
	if [ "$old$mode" = -0644 ] && [[ "$rel" == usr/* && "$rel" != */checks.d/* && "$rel" != */tool-shims/* ]] && [ "$(head -c 2 "$WORK/tree/$path" | tr -d '\0')" = '#!' ]; then
		grep -qsF "$rel" "$B/migrate.sh" || die "$rel is a script but not executable in git"
	fi
	install -D -m "$mode" "$WORK/tree/$path" "$B/rootfs/$rel"
	printf '%s %s %s\n' "$mode" "$old" "$rel" >> "$B/rootfs.list"
done < <(git -C "$REPO" diff -z --name-only --no-renames "$FROM" "$HEAD" -- "$OVERLAY" "${!outside[@]}")

# what the image makes out of its sources: the guides, and the licence texts of all wheels in it (the same for both
# architectures). Texts of packages that are gone go.
in_image() { python3 -I -c 'import json, sys
print("osint-os", *(t["name"] for t in json.load(open(sys.argv[1]))["tools"] if t.get("preinstalled")))' "$1/installer/tools.lock.json"; }
python3 -I "$WORK/tree/installer/docs-html.py" "$WORK/tree/docs" "$WORK/share/docs" || die "the guides cannot be converted"
read -ra locks < <(in_image "$WORK/tree")
for t in "${locks[@]}"; do fetch x86_64 "$WORK/tree/installer/locks/$t.txt" "$WORK/all-wheels"; done
python3 -I "$WORK/tree/installer/licences.py" "$WORK/tree" "$WORK/all-wheels" "$WORK/share/LICENSES" "${locks[@]}" || die "licence texts are not complete"
read -ra locks < <(in_image "$WORK/from")
while IFS= read -r file; do
	[ -e "$WORK/share/LICENSES/$file" ] || printf 'delete - usr/share/osint-os/LICENSES/%s\n' "$file" >> "$B/rootfs.list"
done < <(for t in "${locks[@]}"; do sed -nE 's/^([a-z0-9-]+)==.*/python-\1.txt/p' "$WORK/from/installer/locks/$t.txt"; done | sort -u)
while IFS= read -r file; do
	install -D -m 0644 "$WORK/share/$file" "$B/rootfs/usr/share/osint-os/$file"
	printf '0644 - usr/share/osint-os/%s\n' "$file" >> "$B/rootfs.list"
done < <(cd "$WORK/share" && find docs LICENSES -type f | sort)

{
	echo "version=$version"
	echo "app_version=$version"
	echo "app_wheel=$(basename "$wheel")"
	echo "app_wheel_sha256=$(sha256sum "$wheel" | cut -d' ' -f1)"
	echo "git_commit=$HEAD"
	echo "git_tree=$(git -C "$REPO" rev-parse "$HEAD^{tree}")"
	echo "source=git-archive"
	echo "source_tree_sha256=$(cat "$WORK/dist/SOURCE.sha256")"
	echo "source_date_epoch=$SOURCE_DATE_EPOCH"
	echo "update_from=$from_version"
	echo "update_from_commit=$FROM"
} > "$B/BUILDINFO"
( cd "$B" && find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum -- ) > "$WORK/MANIFEST"
mv "$WORK/MANIFEST" "$B/MANIFEST.sha256"
tar -C "$WORK" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -cf - "$name" \
	| gzip -9n > "$OUT/$name.tar.gz"
size="$(stat -c %s "$OUT/$name.tar.gz")"
[ "$size" -le "$MAX_BUNDLE" ] || { rm -f -- "$OUT/$name.tar.gz"; die "the bundle has $size bytes, more than $MAX_BUNDLE"; }
echo "[build-update] $size bytes" >&2
( cd "$OUT" && sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256" )
