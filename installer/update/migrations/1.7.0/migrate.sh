#!/bin/bash
# OSINT OS 1.6.0 -> 1.7.0 (role 9). Phases: ../README.
# Nothing to do: no file of the overlay, build hook, package, service or library changed since 1.6.0, only the app, the
# guides and the licence texts. The list of towns is part of the app. policy.toml has no new tool and no new setting:
# "record" got the corrections, "open_page" the files. Cases need no step either: the nearest town is looked up when an
# item is read. This file is here for bundles from an older release, whose hooks and packages did change:
# build-update.sh wants a migration of the newest release that was read for the state of now.
set -euo pipefail

case "${1:-}" in
	check|files|wanted|settings|apply|undo|before-removal|after-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
