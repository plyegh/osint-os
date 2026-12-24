#!/bin/bash
# OSINT OS 0.5.0 -> 0.6.0 (role 9). Phases: ../README.
# Hooks 0900, 0905, zz: file modes (set by apply.sh from the bundle) and the packages below. Hook 0920: one more
# profile (osint-watch), which apply.sh installs, compiles and loads.
# Hook 0975 (no other languages, no documentation) and 0980 (ISO layout) are for new images only: an installed
# system keeps its files and goes on getting them, because its owner may use one of those languages.
# The timer osint-watch stays off: each user decides ("osint watch auto on").
set -euo pipefail

# Unused, but harmless: leave only where nothing speaks for a use. remove.txt has them as "orphan", because
# packages of the image recommend them and apt alone would therefore keep them.
OPTIONAL=(colord "modemmanager usb-modeswitch" qt5ct)
MM_MASK=/etc/systemd/system/ModemManager.service

installed() { [ "$(dpkg-query -W -f '${db:Status-Abbrev}' "$1" 2>/dev/null)" = "ii " ]; }
listed() { sed -nE 's/^(remove|orphan) //p' remove.txt | sort -u; }
plan() { apt-get -s "$@" 2>/dev/null | sed -nE 's/^(Purg|Remv) ([^ :]+).*/\2/p' | sort -u; }
# No "| grep -q" in here: with pipefail its early exit kills the program before it (SIGPIPE), and "found"
# becomes "not found". Look at the output instead.
# asked_for <name>: somebody installed it by name on this system
asked_for() {
	[ -n "$(zgrep -hE '^Commandline: ' /var/log/apt/history.log* 2>/dev/null \
		| grep -E '^Commandline: [^ ]+ (.* )?(install|reinstall) ' | grep -E "[ /]$1([ :=]|\$)")" ]
}

# wanted <names>: why this optional group stays; no output = it may go
wanted() {
	local p users
	for p in "$@"; do
		installed "$p" || continue
		if asked_for "$p"; then echo "you installed $p"; return; fi
		# in the image these are marked as automatically installed
		if [ "$p" != qt5ct ] && [ -z "$(apt-mark showauto "$p")" ]; then echo "you marked $p as wanted"; return; fi
		users="$(dpkg-query -W -f '${db:Status-Abbrev}|${Package}|${Pre-Depends}, ${Depends}, ${Recommends}\n' \
			| awk -F'|' -v p="$p" '/^ii / { n = $2; sub(/^[^|]*\|[^|]*\|/, ""); gsub(/\([^)]*\)|:any/, ""); gsub(/[ ,|]+/, " ")
				if (index(" " $0 " ", " " p " ")) print n }' \
			| grep -vxE 'xfce4-settings|network-manager|libmm-glib0|modemmanager|usb-modeswitch-data' || true)"
		if [ -n "$users" ]; then echo "${users//$'\n'/, } uses $p"; return; fi
	done
	case " $* " in
		*" modemmanager "*)
			if [ "$(readlink "$MM_MASK")" != /dev/null ]; then echo "you turned ModemManager on"; return; fi
			if grep -qsE '^type=(gsm|cdma)$' /etc/NetworkManager/system-connections/*; then echo "you have a mobile broadband connection"; return; fi ;;
		*" qt5ct "*)
			if [ -z "$(plan --auto-remove purge qt5ct | grep -x libqt5core5t64)" ]; then echo "another program uses Qt 5"; return; fi ;;
	esac
	users="$(comm -23 <(plan purge "$@") <(listed) | tr '\n' ' ')"
	[ -z "$users" ] || echo "$users would go too"
}

optional() { # optional <command>: run it with the names of each group that may go
	local group names p why
	for group in "${OPTIONAL[@]}"; do
		names=()
		for p in $group; do if installed "$p"; then names+=("$p"); fi; done
		[ "${#names[@]}" -gt 0 ] || continue
		why="$(wanted "${names[@]}")"
		if [ -n "$why" ]; then echo "  ${names[*]}: stays, $why"; else "$1" "${names[@]}"; fi
	done
}
say_goes() { echo "  $*: unused, will be removed"; }
purge() { apt-get -q -y -o DPkg::Lock::Timeout=300 purge "$@" >/dev/null || echo "note: not removed: $*"; }

check() {
	local p
	for p in $(sed -n 's/^remove //p' remove.txt); do
		if installed "$p" && asked_for "$p"; then
			echo "osint-os-update: you installed $p yourself. 0.6.0 removes it (a helper with root rights that OSINT OS does not need).
Remove it first (sudo apt purge $p); you can install it again after the update." >&2
			return 1
		fi
	done
	# as in before-removal, which runs only when there is something in "remove"
	for p in $(sed -n 's/^remove //p' remove.txt); do
		if installed "$p"; then echo "also no longer part of OSINT OS:"; optional say_goes; return 0; fi
	done
}

before_removal() { optional purge; }

# The mask also holds for a later installation (hook 0910), but the package's own cleanup may take it away.
after_removal() {
	installed modemmanager || [ -e "$MM_MASK" ] || [ -L "$MM_MASK" ] || ln -s /dev/null "$MM_MASK"
}

case "${1:-}" in
	check) check ;;
	before-removal) before_removal ;;
	after-removal) after_removal ;;
	# the new AppArmor rules keep Studio, Firefox and the AI gateway from making these themselves
	user) mkdir -p "$HOME/.config" "$HOME/.local/share" ;;
	files|apply|undo) ;;
	*) echo "usage: migrate.sh check|files|apply|undo|before-removal|after-removal|user" >&2; exit 2 ;;
esac
