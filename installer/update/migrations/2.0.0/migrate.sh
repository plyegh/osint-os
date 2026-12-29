#!/bin/bash
# OSINT OS 1.7.0 -> 2.0.0 (role 9). Phases: ../README.
# Nothing to do: no build hook, package, service or library changed since 1.7.0. Three files of the overlay did (ai/launch,
# ai/install-cli, firstboot); they are copied like every other, and firstboot does not ask a second time where it is
# done. policy.toml has no new tool and no new setting. Cases need no step either: "same_address" is worked out when an
# item is read, and " (HTTP 404)" behind a source is text of a note.
# This file is here for bundles from an older release, above all from 1.0.1, whose hooks and packages did change:
# build-update.sh wants a migration of the newest release that was read for the state of now.
set -euo pipefail

case "${1:-}" in
	check|files|wanted|settings|apply|undo|before-removal|after-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
