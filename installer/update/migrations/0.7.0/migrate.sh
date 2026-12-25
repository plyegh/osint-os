#!/bin/bash
# OSINT OS 0.6.0 -> 0.7.0 (role 9). Phases: ../README.
# Read for this release: hook 0900 (modes and owners, set by apply.sh from the bundle), hook 0920 (more AppArmor
# profiles, which apply.sh installs, compiles and loads) and hook zz (checks of a new image only). No package leaves;
# Maigret's unused packages are uninstalled by apply.sh from the lock. Hook 0915 is repeated here: it takes away
# actions of the file manager that open files outside the confined viewers (dpkg.cfg.d/osint-os keeps them away).
set -euo pipefail

files() {
	(cd / && find usr/lib/*/thunarx-3/thunar-apr.so usr/lib/*/thunarx-3/thunar-wallpaper-plugin.so \
		usr/share/polkit-1/actions/org.xfce.thunar.policy usr/share/polkit-1/actions/org.xfce.mousepad.policy \
		usr/share/Thunar/sendto -name '*.*' ! -type d 2>/dev/null) || true
}

# Diversions of keep-config that are new in this version (0.6.0 has the others)
undo() {
	local t=/usr/share/kali-themes/etc/xdg/Thunar/uca.xml
	[ "$(dpkg-divert --truename "$t")" = "$t" ] || dpkg-divert --local --no-rename --divert "$t.kali-dist" --remove "$t" >/dev/null
}

case "${1:-}" in
	check)
		# the new wrappers start viewers through bubblewrap
		[ -x /usr/bin/bwrap ] || { echo "bubblewrap is missing: sudo apt-get install bubblewrap" >&2; exit 1; } ;;
	files) files; sh rootfs/usr/lib/osint-os/keep-config --list ;;
	apply) files | (cd / && xargs -r rm -f --); /usr/lib/osint-os/keep-config ;;
	undo) undo ;;
	before-removal|after-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
