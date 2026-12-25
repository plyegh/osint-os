#!/bin/bash
# OSINT OS 0.6.0 -> 0.7.0 (role 9). Phases: ../README.
# Read for this release: hook 0900 (modes and owners, set by apply.sh from the bundle), hook 0920 (six more AppArmor
# profiles, which apply.sh installs, compiles and loads) and hook zz (checks of a new image only). No package leaves,
# and Maigret's unused packages are uninstalled by apply.sh from the lock. So there is nothing to do here but this:
set -euo pipefail

case "${1:-}" in
	check)
		# the new wrappers start viewers through bubblewrap
		[ -x /usr/bin/bwrap ] || { echo "bubblewrap is missing: sudo apt-get install bubblewrap" >&2; exit 1; } ;;
	after-removal|apply|before-removal|files|undo|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
