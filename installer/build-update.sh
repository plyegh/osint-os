#!/bin/bash
# OSINT OS (role 9): build the update bundle for installed systems (see installer/update/apply.sh).
#
#   installer/build-update.sh <from-commit> <out-dir>
#
# <from-commit> is the commit of the release being updated. The bundle is only possible when the
# hash-locked Python libraries of the app did not change since then, and the locks of the external tools
# only lost packages (apply.sh uninstalls them, without a network); more needs a new ISO. A tool that is new in
# the image travels as its hash-locked wheels, for both architectures. Changed build hooks, a changed kernel
# command line or removed packages need a reviewed migration: installer/update/migrations/<version>/ (README
# there; its debs.txt pins new Kali packages that travel in the bundle). A release that only changes the app and
# overlay files (a hotfix) needs none, and no network on the installed system.
# Built from `git archive HEAD`: commit first. The result, osint-os-update-<version>.tar.gz, is
# reproducible (same commits = same bytes) and works on amd64 and arm64 (pure-Python wheel, tool wheels for
# both, packages without an architecture; others come from Kali).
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

same=(installer/locks/osint-os.txt installer/locks/ai-clis installer/shims data/catalog/NOTICE.md)
git -C "$REPO" diff --quiet "$FROM" "$HEAD" -- "${same[@]}" \
	|| die "libraries, tool shims or the catalog licence note changed since $FROM: this release needs a new ISO"
OVERLAY=os/overlay/includes.chroot
version="$(git -C "$REPO" show "$HEAD:VERSION")" from_version="$(git -C "$REPO" show "$FROM:VERSION")"
[ "$version" != "$from_version" ] || die "VERSION is still $version"
[ "$(printf '%s\n' "$from_version" "$version" | sort -V | tail -n 1)" = "$version" ] || die "$version is older than $from_version"

# Build inputs that change an installed system in ways a file copy does not: somebody has to have
# read this exact state and written the migration for it.
MIG="installer/update/migrations/$version"
inputs=(os/overlay/hooks os/build.sh os/live-build-config.lock os/overlay/includes.installer os/kali-config)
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
mkdir -p "$B/rootfs" "$B/wheels" "$B/debs"

"${PYTHON:-python3}" -m venv "$WORK/venv"
"$WORK/venv/bin/python" -I -m pip install -q --no-cache-dir --require-hashes --only-binary :all: --no-deps \
	-r "$WORK/tree/installer/locks/build.txt"
wheel="$("$HERE/build-app-wheel.sh" "$WORK/tree" "$WORK/dist" "$WORK/venv/bin/python")"
cp "$wheel" "$B/"
cp "$WORK/tree/installer/update/apply.sh" "$B/"
cp "$WORK/tree/installer/locks/osint-os.txt" "$B/osint-os.lock"

# new tools: the wheels of their lock for both architectures (tags as in stage-payload.sh)
printf '%s' "${added:+$added$'\n'}" > "$B/new-tools.txt"
for t in $added; do
	for arch in x86_64 aarch64; do
		platforms=()
		for m in {28..17}; do platforms+=(--platform "manylinux_2_${m}_$arch"); done
		"$WORK/venv/bin/python" -I -m pip download -q --no-cache-dir --require-hashes --no-deps --only-binary :all: \
			--python-version 3.14 --implementation cp "${platforms[@]}" --platform "manylinux2014_$arch" \
			-d "$B/wheels" -r "$WORK/tree/installer/locks/$t.txt"
	done
done

# packages: new entries of the image's list, and the reviewed list of removals
comm -13 <(pkgs "$FROM") <(pkgs "$HEAD") > "$B/packages.txt"
: > "$B/remove.txt"
[ ! -f "$WORK/tree/$MIG/remove.txt" ] || cp "$WORK/tree/$MIG/remove.txt" "$B/"
[ ! -f "$WORK/tree/$MIG/migrate.sh" ] || cp "$WORK/tree/$MIG/migrate.sh" "$B/"
! grep -qvE '^(#|(remove|orphan|unused|keep|frees) [a-z0-9][a-z0-9.+-]+$)' "$B/remove.txt" || die "bad line in remove.txt"
gone="$(comm -23 <(comm -23 <(pkgs "$FROM") <(pkgs "$HEAD")) <(sed -nE 's/^(remove|unused|keep) //p' "$B/remove.txt" | sort -u))"
[ -z "$gone" ] || die "removed from the image but not in $MIG/remove.txt: ${gone//$'\n'/ }"

# new packages that travel in the bundle: "<sha256> <path below the Kali mirror>"
if [ -f "$WORK/tree/$MIG/debs.txt" ]; then
	while read -r sha path; do
		file="${path##*/}"
		[[ "$sha" =~ ^[0-9a-f]{64}$ && "$path" =~ ^pool/[A-Za-z0-9./+-]+/[a-z0-9.+-]+_[A-Za-z0-9.+~-]+_all\.deb$ && "$path" != *..* ]] \
			|| die "bad line in $MIG/debs.txt: $path"
		grep -qxF "${file%%_*}" "$B/packages.txt" || die "${file%%_*} is in $MIG/debs.txt, but it is not a new package"
		if [ -f "${DEB_CACHE:-}/$file" ]; then cp -- "$DEB_CACHE/$file" "$B/debs/$file"
		else curl -q -sS --fail --location --proto =https --proto-redir =https --max-filesize "$MAX_BUNDLE" \
			-o "$B/debs/$file" -- "$KALI_MIRROR/$path" || die "cannot download $file (another version by now?)"; fi
		echo "$sha  $B/debs/$file" | sha256sum --quiet --strict -c - || die "$file is not the pinned file"
	done < <(sed -E '/^(#|$)/d' "$WORK/tree/$MIG/debs.txt")
fi

# changed system files: "<mode, or delete> <sha256 of the previous version or -> <path>"
: > "$B/rootfs.list"
# the files outside the overlay that the image has as they are
declare -A outside=([data/catalog/catalog.json]=usr/share/osint-os/catalog/catalog.json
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
