#!/bin/bash
# OSINT OS (role 9): fetch the package lists (SBOM) of the newest image for the daily scan.
#
#   REPO=owner/name GH_TOKEN=... installer/ci/latest-sbom.sh <empty dir>
#
# The newest published release vX.Y.Z; while there is none, the newest successful build-iso run that still has its
# artifact sbom-<architecture>. Prints where they come from, or nothing when there is neither. Every error of GitHub
# ends this with a status other than 0: an error is not "no release".
set -euo pipefail
dir="${1:?usage: latest-sbom.sh <empty dir>}"
mkdir -p "$dir"

tag="$(gh api "repos/$REPO/releases?per_page=100" --jq \
	'[.[] | select((.draft or .prerelease) | not) | .tag_name | select(test("^v[0-9]"))][0] // ""')"
if [ -n "$tag" ]; then
	gh release download "$tag" --repo "$REPO" --pattern '*.spdx.json' --dir "$dir" >&2
	from="release $tag"
else
	# only runs of this repository that somebody with write access started
	runs="$(gh api "repos/$REPO/actions/workflows/build-iso.yml/runs?status=success&per_page=50" --jq \
		'.workflow_runs[] | select(.event == "push" or .event == "workflow_dispatch")
		| select(.head_repository.full_name == .repository.full_name) | .id')"
	from=""
	for run in $runs; do
		names="$(gh api "repos/$REPO/actions/runs/$run/artifacts?per_page=100" --jq \
			'.artifacts[] | select(.expired | not) | .name | select(startswith("sbom-"))')"
		# a build of one architecture says nothing about the other
		[[ "$names" == *sbom-amd64* && "$names" == *sbom-arm64* ]] || continue
		gh run download "$run" --repo "$REPO" --pattern 'sbom-*' --dir "$dir/parts" >&2
		find "$dir/parts" -type f -name '*.spdx.json' -exec mv -n -t "$dir" -- {} +
		rm -rf -- "$dir/parts"
		from="build-iso run $run (no release is published yet)"
		break
	done
	[ -n "$from" ] || exit 0
fi
[ -n "$(find "$dir" -maxdepth 1 -name '*.spdx.json' -size +0)" ] || { echo "latest-sbom: no SBOM in $from" >&2; exit 1; }
echo "$from"
