#!/bin/bash
# OSINT OS 0.9.0 -> 1.0.0 (role 9). Phases: ../README.
# Read for this release: hook 0500 (guides and licence texts, which are files of the bundle), hook 0900 (modes, set by
# apply.sh) and hook zz (checks of a new image only). No package comes or goes. The new versions of the Python libraries
# come with the bundle (libraries.req), and apply.sh installs, compiles and loads changed AppArmor profiles.
set -euo pipefail

case "${1:-}" in
	check|files|wanted|settings|apply|undo|before-removal|after-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
