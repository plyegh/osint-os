#!/bin/bash
# OSINT OS 0.5.0 -> 0.6.0 (role 9). Phases: ../README. The hooks changed only in file modes (0900: the helper
# watch-timer and the osint-watch units, set by apply.sh from the bundle) and in a build check. The timer stays
# off: each user decides ("osint watch auto on").
set -euo pipefail
case "${1:-}" in
	check|files|apply|undo|before-removal|after-removal|user) ;;
	*) echo "usage: migrate.sh check|files|apply|undo|before-removal|after-removal|user" >&2; exit 2 ;;
esac
