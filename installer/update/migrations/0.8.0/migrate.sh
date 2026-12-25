#!/bin/bash
# OSINT OS 0.7.0 -> 0.8.0 (role 9). Phases: ../README.
# New packages (languages of the text recognition) and the two new tools come with the bundle (debs.txt,
# new-tools.txt); apply.sh installs them. Here: which of the packages that left the image somebody uses, and hooks
# 0905 (set-uid bits, the PTP helper of GStreamer, Debian's archive keys), 0910 (mask of uuidd) and HARDEN in
# os/build.sh (ia32_emulation=0). Hooks 0900, 0920, zz: modes and profiles, set by apply.sh, and checks of the image.
# Hook 0975 (languages, MathJax) is for new images only, see 0.6.0.
set -euo pipefail

GRUB=/etc/default/grub.d/90-osint-hardening.cfg
KEYS=/etc/apt/trusted.gpg.d
MASKS=(/etc/systemd/system/uuidd.socket /etc/systemd/system/uuidd.service)
SETUID=(/usr/lib/openssh/ssh-keysign /usr/bin/chfn /usr/bin/chsh /usr/bin/gpasswd /usr/bin/newgrp)
SAVED=/var/lib/osint-os/update-backup/statoverrides   # "undo" runs from the same directory

update_grub() { if command -v update-grub >/dev/null; then update-grub >/dev/null 2>&1; fi; }

people() { getent passwd | awk -F: '$3 >= 1000 && $3 < 60000 && $6 ~ /^\/home\// { print $6 }'; }
# config <pattern> <files or directories>: a line fits. No "| grep -q": see migrations/0.6.0
config() { [ -n "$(grep -rsE -m 1 -- "$1" "${@:2}" 2>/dev/null)" ]; }
# typed: what was typed in the terminals of this system. Only regular files: a pipe with this name would block
typed() {
	{ people; echo /root; } | while IFS= read -r h; do
		find "$h" -maxdepth 1 -type f \( -name .zsh_history -o -name .bash_history \) -size -65536k -exec cat {} + 2>/dev/null || true
	done
}

wanted() {
	local p c id f h cmds pdirs=() nm=/etc/NetworkManager/system-connections
	cmds="$(typed | tr -c 'A-Za-z0-9_.\n-' ' ' | tr -s ' ' '\n' | sort -u)"
	uses() { for c in "${@:2}"; do if [[ $'\n'"$cmds"$'\n' == *$'\n'"$c"$'\n'* ]]; then echo "$1: $c was used in a terminal"; return; fi; done; }
	uses sn0int sn0int; uses gitleaks gitleaks; uses wget wget; uses xclip xclip; uses tmux tmux; uses jq jq
	uses vim-tiny vi vim vim.tiny; uses sqlite3 sqlite3; uses plocate locate plocate; uses ffplay ffplay
	uses apt-file apt-file; uses reportbug reportbug; uses cron crontab; uses lm-sensors sensors; uses easy-rsa easyrsa make-cadir
	uses kali-tweaks kali-tweaks; uses dnsmasq-base dnsmasq

	# somebody's own jobs: a crontab, or a file for cron that no package brought
	f="$({ find /var/spool/cron/crontabs /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly \
		-type f ! -name .placeholder 2>/dev/null || true; } | while IFS= read -r p; do dpkg-query -S "$p" >/dev/null 2>&1 || printf '%s ' "$p"; done)"
	[ -z "$f" ] || echo "cron: ${f% }"
	if config '^(type=pppoe|\[pppoe\])' "$nm"; then echo "ppp: you have a DSL connection"; fi
	if config '^type=(gsm|cdma)$' "$nm"; then echo "mobile-broadband-provider-info: you have a mobile broadband connection"; fi
	if config '^method=shared$' "$nm"; then echo "dnsmasq-base: you share a network connection"; fi
	if config '^[[:space:]]*(Entry|Exit|Middle|ExcludeExit|Exclude)Nodes.*\{' /etc/tor; then echo "tor-geoipdb: your Tor settings name countries"; fi

	while IFS= read -r h; do pdirs+=("$h/.config/xfce4"); done < <(people)
	for p in $(sed -nE 's/^unused (xfce4-.*-plugin)$/\1/p' remove.txt); do
		id="$(dpkg-query -L "$p" 2>/dev/null | sed -nE 's|^/usr/share/xfce4/panel/plugins/(.*)\.desktop$|\1|p')" || true
		[ -n "$id" ] || continue
		if config "value=\"$id\"" "${pdirs[@]}"; then echo "$p: it is in a panel"; fi
	done
	for p in gnome:gnome-icon-theme Tango:tango-icon-theme; do
		if config "name=\"IconThemeName\".*value=\"${p%:*}\"" "${pdirs[@]}"; then echo "${p#*:}: somebody chose these icons"; fi
	done
}

# without_ia32: this system has 32-bit programs, or is not a PC
without_ia32() { [ "$(dpkg --print-architecture)" != amd64 ] || [ -n "$(dpkg --print-foreign-architectures)" ]; }
# debian_source: a package source of Debian that relies on Debian's keys being accepted everywhere
debian_source() {
	local f
	for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
		[ -f "$f" ] || continue
		if config '^[^#]*debian\.org' "$f" && ! config '^[^#]*[Ss]igned-[Bb]y' "$f"; then return 0; fi
	done
	return 1
}

files() {
	(cd / && find ".$KEYS" -name 'debian-archive-*' 2>/dev/null; find ./usr/lib/*/gstreamer1.0/gstreamer-1.0/gst-ptp-helper 2>/dev/null) \
		| sed 's|^\./||' || true
	printf '%s\n' "${GRUB#/}" "${MASKS[@]#/}"
}

apply() {
	local f
	rm -f /usr/lib/*/gstreamer1.0/gstreamer-1.0/gst-ptp-helper
	if debian_source; then echo "note: Debian's archive keys stay accepted, because a package source of yours needs them"
	else rm -f "$KEYS"/debian-archive-*; fi
	for f in "${MASKS[@]}"; do [ -e "$f" ] || [ -L "$f" ] || ln -s /dev/null "$f"; done
	for f in "${SETUID[@]}"; do
		if [ ! -f "$f" ] || dpkg-statoverride --list "$f" >/dev/null; then continue; fi
		stat -c '%a %u:%g %n' "$f" >>"$SAVED"
		sync -f "$SAVED"
		dpkg-statoverride --update --add root root 0755 "$f"
	done
	if without_ia32; then echo "note: 32-bit programs stay possible, because this system is set up for them"
	elif [ -f "$GRUB" ] && ! config ' ia32_emulation=' "$GRUB"; then
		sed -i '/^GRUB_CMDLINE_LINUX=/s/ vsyscall=none / vsyscall=none ia32_emulation=0 /' "$GRUB"
		update_grub
	fi
}

undo() {
	local mode owner f list
	list="$(dirname "$(readlink -f "$0")")/statoverrides"
	if [ -f "$list" ]; then
		while read -r mode owner f; do
			if dpkg-statoverride --list "$f" >/dev/null; then dpkg-statoverride --remove "$f" >/dev/null; fi
			chown "$owner" "$f"
			chmod "$mode" "$f"
		done <"$list"
	fi
	update_grub
}

case "${1:-}" in
	files|apply|undo) "$1" ;;
	wanted) wanted ;;
	check|before-removal|after-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
