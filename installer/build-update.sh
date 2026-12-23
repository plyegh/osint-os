#!/bin/bash
# OSINT OS (role 9): build the update bundle for installed systems (see installer/update/apply.sh).
#
#   installer/build-update.sh <from-commit> <out-dir>
#
# <from-commit> is the commit of the release being updated. The bundle is only possible when the
# hash-locked Python libraries, the external tool pins and the catalog did not change since then;
# everything else needs a new ISO. Built from `git archive HEAD`: commit first. The result,
# osint-os-update-<version>.tar.gz, is reproducible (same commits = same bytes) and works on
# amd64 and arm64 (pure-Python wheel, packages come from Kali).
set -euo pipefail
umask 022
export LC_ALL=C TZ=UTC PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1

die() { printf '[build-update] ERROR: %s\n' "$*" >&2; exit 1; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
FROM="$(git -C "$REPO" rev-parse --verify "${1:?usage: build-update.sh <from-commit> <out-dir>}^{commit}")"
OUT="${2:?usage: build-update.sh <from-commit> <out-dir>}"
HEAD="$(git -C "$REPO" rev-parse HEAD)"
SOURCE_DATE_EPOCH="$(git -C "$REPO" log -1 --format=%ct "$HEAD")"
export SOURCE_DATE_EPOCH
[ -z "$(git -C "$REPO" status --porcelain --untracked-files=no)" ] || die "commit your changes first"

same=(installer/locks installer/tools.lock.json installer/shims data/catalog os/overlay/hooks)
git -C "$REPO" diff --quiet "$FROM" "$HEAD" -- "${same[@]}" \
	|| die "libraries, tool pins, catalog or install hooks changed since $FROM: this release needs a new ISO"
OVERLAY=os/overlay/includes.chroot
[ -z "$(git -C "$REPO" diff --name-only --no-renames --diff-filter=D "$FROM" "$HEAD" -- "$OVERLAY")" ] \
	|| die "overlay files were removed since $FROM: not supported by apply.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/tree" "$OUT"
git -C "$REPO" archive "$HEAD" | tar -x -C "$WORK/tree"
version="$(cat "$WORK/tree/VERSION")" from_version="$(git -C "$REPO" show "$FROM:VERSION")"
[ "$version" != "$from_version" ] || die "VERSION is still $version"
name="osint-os-update-$version" B="$WORK/osint-os-update-$version"
mkdir -p "$B/rootfs"

"${PYTHON:-python3}" -m venv "$WORK/venv"
"$WORK/venv/bin/python" -I -m pip install -q --no-cache-dir --require-hashes --only-binary :all: --no-deps \
	-r "$WORK/tree/installer/locks/build.txt"
wheel="$("$HERE/build-app-wheel.sh" "$WORK/tree" "$WORK/dist" "$WORK/venv/bin/python")"
cp "$wheel" "$B/"
cp "$WORK/tree/installer/update/apply.sh" "$B/"
cp "$WORK/tree/installer/locks/osint-os.txt" "$B/osint-os.lock"

# new entries of the image's package list
pkgs() { git -C "$REPO" show "$1:os/kali-config/variant-osint/package-lists/osint.list.chroot" \
	| sed -E 's/#.*//; s/[[:space:]]+$//' | grep -E '^[a-z0-9]' | sort -u; }
[ -z "$(comm -23 <(pkgs "$FROM") <(pkgs "$HEAD"))" ] || die "packages were removed since $FROM: not supported"
comm -13 <(pkgs "$FROM") <(pkgs "$HEAD") > "$B/packages.txt"
[ -s "$B/packages.txt" ] || die "no new packages (apply.sh expects at least one)"

# changed system files: "<mode> <sha256 of the previous version or -> <path>"
: > "$B/rootfs.list"
while IFS= read -r -d '' path; do
	rel="${path#"$OVERLAY"/}"
	[[ "$rel" =~ ^(etc|usr)/[A-Za-z0-9._/@+-]+$ ]] || die "unexpected overlay path: $rel"
	mode=0644
	[ "$(git -C "$REPO" ls-tree "$HEAD" -- "$path" | cut -c1-6)" != 100755 ] || mode=0755
	old=-
	if git -C "$REPO" cat-file -e "$FROM:$path" 2>/dev/null; then
		old="$(git -C "$REPO" show "$FROM:$path" | sha256sum | cut -d' ' -f1)"
	fi
	install -D -m "$mode" "$WORK/tree/$path" "$B/rootfs/$rel"
	printf '%s %s %s\n' "$mode" "$old" "$rel" >> "$B/rootfs.list"
done < <(git -C "$REPO" diff -z --name-only --no-renames "$FROM" "$HEAD" -- "$OVERLAY")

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
( cd "$OUT" && sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256" )
