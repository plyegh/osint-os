#!/bin/bash
# OSINT OS (role 9): succeeds only when the workflow "ci" passed for a commit. Waits while it is running.
#
#   REPO=owner/name GH_TOKEN=... installer/ci/ci-green.sh <commit>
#
# Only runs for a push or started by hand count: a pull request can bring its own version of the workflow.
set -euo pipefail
sha="${1:?usage: ci-green.sh <commit>}"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "ci-green: bad commit" >&2; exit 2; }
for ((i = 0; i < 45; i++)); do
	[ "$i" -eq 0 ] || sleep "${PAUSE:-60}"
	state="$(gh api "repos/$REPO/actions/workflows/ci.yml/runs?head_sha=$sha&per_page=100" --jq \
		'[.workflow_runs[] | select(.event == "push" or .event == "workflow_dispatch")] | sort_by(.run_number) | last
		| if . == null then "none" else "\(.status) \(.conclusion)" end')"
	echo "ci-green: ${sha:0:12}: $state"
	case "$state" in
		"completed success") exit 0 ;;
		completed*) echo "::error::CI did not pass for this commit ($state)"; exit 1 ;;
	esac
done
echo "::error::no finished CI run for this commit ($state): run the workflow ci on it, then this job again"
exit 1
