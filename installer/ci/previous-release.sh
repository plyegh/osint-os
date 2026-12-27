#!/bin/bash
# OSINT OS (role 9): print the commit of the release that the update bundle of this version starts from.
#
#   installer/ci/previous-release.sh        (cwd = repository with its history and tags)
#
# installer/update/migrations/<version>/from names it, for releases without a tag. Without that file it is the newest
# tag vX.Y.Z below VERSION.
set -euo pipefail
die() { printf 'previous-release: %s\n' "$*" >&2; exit 1; }

version="$(cat VERSION)"
[[ "$version" =~ ^[0-9]+(\.[0-9]+){2}$ ]] || die "bad VERSION"
file="installer/update/migrations/$version/from"
if [ -e "$file" ]; then
	from="$(cat "$file")"
	[[ "$from" =~ ^[0-9a-f]{40}$ ]] || die "bad commit in $file"
	old="$(git show "$from:VERSION")" || die "commit $from is not in this repository"
	tagged="$(git rev-parse -q --verify "refs/tags/v$old^{commit}")" || tagged="$from"
	[ "$tagged" = "$from" ] || die "$file names $from, but the tag v$old is $tagged"
else
	tag="$({ git tag -l 'v*' | grep -xE 'v[0-9]+(\.[0-9]+){2}' | grep -vxF "v$version" || true; echo "v$version"; } \
		| sort -V | grep -xF -B1 "v$version" | sed -n 1p)"
	[ "$tag" != "v$version" ] || die "no release before $version: put its commit into $file"
	from="$(git rev-parse --verify "refs/tags/$tag^{commit}")"
fi
git merge-base --is-ancestor "$from" HEAD || die "$from is not in the history of this commit"
echo "$from"
