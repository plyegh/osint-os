#!/bin/bash
# OSINT OS 1.0.1 -> 1.1.0 (role 3). Phases: ../README.
# Hook 0930: spice-vdagent (clipboard with the host) is in the image, off, and only our own unit starts it (HARDENING #30).
# The package comes from Kali (package list), or somebody installed it before by hand: then it was made to start by
# itself, or was started. Either way it ends as in a new image: off, until the user turns it on (menu "Clipboard
# sharing"). gir1.2-vte-2.91 is only a new package. Hooks 0500 and 0900: modes, set by apply.sh; 0920: the profiles are
# loaded by apply.sh; 0950: checksums, by apply.sh; zz: checks of the image.
set -euo pipefail

# the package's own ways to start (the same list: hook 0930); dpkg.cfg.d/osint-os keeps them away from now on
START=(etc/init.d/spice-vdagent etc/xdg/autostart/spice-vdagent.desktop usr/share/gdm/greeter/autostart/spice-vdagent.desktop
	usr/lib/udev/rules.d/70-spice-vdagentd.rules usr/lib/systemd/system/spice-vdagent.service
	usr/lib/systemd/system/spice-vdagentd.service usr/lib/systemd/system/spice-vdagentd.socket
	usr/lib/systemd/user/spice-vdagent.service usr/lib/systemd/user/graphical-session.target.wants/spice-vdagent.service)
MASKS=(etc/systemd/system/spice-vdagent.service etc/systemd/system/spice-vdagentd.service etc/systemd/system/spice-vdagentd.socket
	etc/systemd/user/spice-vdagent.service)

rc_links() { # start links of the old kind, and what "systemctl enable" may have left
	local f
	for f in /etc/rc?.d/[SK]??spice-vdagent /etc/systemd/system/*.wants/spice-vdagent*.{service,socket} \
		/etc/systemd/user/*.wants/spice-vdagent.service; do
		[ ! -L "$f" ] || printf '%s\n' "${f#/}"
	done
}

files() {
	printf '%s\n' "${START[@]}" "${MASKS[@]}"
	rc_links
}

reload() {
	systemctl daemon-reload 2>/dev/null || true
	udevadm control --reload 2>/dev/null || true
}

apply() {
	local f
	systemctl stop spice-vdagentd.socket spice-vdagentd.service 2>/dev/null || true
	# not when the update runs a second time and the user has turned it on in between
	if ! systemctl is-enabled --quiet osint-clipboard.service 2>/dev/null; then
		pkill -x spice-vdagent 2>/dev/null || true
		pkill -x spice-vdagentd 2>/dev/null || true
	fi
	while IFS= read -r f; do rm -f -- "/$f"; done < <(rc_links)
	for f in "${START[@]}"; do rm -f -- "/$f"; done
	mkdir -p /etc/systemd/user
	for f in "${MASKS[@]}"; do ln -sfn /dev/null "/$f"; done
	reload
}

case "${1:-}" in
	files|apply) "$1" ;;
	undo) reload ;;
	check|wanted|settings|before-removal|after-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
