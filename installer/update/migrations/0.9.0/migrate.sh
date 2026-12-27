#!/bin/bash
# OSINT OS 0.8.0 -> 0.9.0 (role 9). Phases: ../README.
# Ghostscript leaves (hook 0905, HARDENING #70). The document viewer depends on its library as a package, so first
# drop-ghostscript takes the PostScript and DVI parts out of the viewer and puts an empty package in the place of
# libspectre1. That comes after the point of no return: nothing here needs a way back.
# Hooks 0900 and zz: modes, set by apply.sh, and checks of the image.
set -euo pipefail

case "${1:-}" in
	before-removal) /usr/lib/osint-os/drop-ghostscript ;;
	check|files|wanted|settings|apply|undo|after-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
