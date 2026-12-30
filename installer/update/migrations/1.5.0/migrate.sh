#!/bin/bash
# OSINT OS 1.4.0 -> 1.5.0 (role 9). Phases: ../README.
# Nothing to do: no file of the overlay, build hook, package, service or library changed since 1.4.0, only the app and
# the guides. Cases need no step either: relations are read as they are and merged in the new way when they are seen
# again. This file is here for bundles from 1.0.1 to 1.3.0: hooks and packages changed since 1.0.1, and
# build-update.sh wants a migration of the newest release that was read for the state of now.
set -euo pipefail

case "${1:-}" in
	check|files|wanted|settings|apply|undo|before-removal|after-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
