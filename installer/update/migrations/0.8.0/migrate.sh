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

# config <pattern> <files or directories>: a line fits. No "| grep -q": see migrations/0.6.0
config() { [ -n "$(grep -rsE -m 1 -- "$1" "${@:2}" 2>/dev/null)" ]; }

# What the people of this system typed in a terminal and set in the desktop. Read with the rights of
# the person, not as root: only regular files, no links, with a limit for size and time. A link to /proc would never end.
# shellcheck disable=SC2016 # expands in the other shell
readonly TYPED='find "$HOME/" -maxdepth 1 -type f \( -name .zsh_history -o -name .bash_history \) -size -65536k -exec cat {} +'
# shellcheck disable=SC2016
readonly DESKTOP='sub=.config/xfce4/xfconf/xfce-perchannel-xml
[ "$(realpath -e -- "$HOME/$sub")" = "$(realpath -e -- "$HOME")/$sub" ] || exit 0
find "$HOME/$sub" -maxdepth 1 -type f -name "*.xml" -size -1024k -exec cat {} +'
readonly SECONDS_EACH=20
own_files() { # <TYPED or DESKTOP>
	local name uid home
	while IFS=: read -r name _ uid _ _ home _; do
		if [ "$uid" -lt 1000 ] || [ "$uid" -ge 60000 ] || [[ "$home" != /home/* ]] || [ ! -d "$home" ]; then continue; fi
		# the outer limits: another program of this user could stop the inner one or keep the pipe open
		(cd / && timeout -k 2 "$((SECONDS_EACH + 5))" setsid -w runuser -u "$name" -- env -i HOME="$home" PATH=/usr/bin:/bin LC_ALL=C.UTF-8 \
			timeout -k 2 "$SECONDS_EACH" /bin/bash -c "$1" </dev/null 2>/dev/null) \
			| timeout "$((SECONDS_EACH + 5))" head -c 150000000 | tr -d '\0' \
			|| echo "note: not all settings of $name could be read" >&2
	done < <(getent passwd)
}
# unowned <directory>...: files and links for cron that no package brought
unowned() {
	{ find "$@" \( -type f -o -type l \) ! -name .placeholder 2>/dev/null || true; } | while IFS= read -r p; do
		dpkg-query -S "$p" >/dev/null 2>&1 || printf '%s ' "$p"
	done
}
# changed <file> <package>: it is a configuration file of the package, and not as the package brought it
changed() {
	local sum
	sum="$(dpkg-query -W -f '${Conffiles}\n' "$2" 2>/dev/null | awk -v f="$1" '$1 == f { print $2 }')" || true
	[ -n "$sum" ] && [ -f "$1" ] && [ "$(md5sum <"$1")" != "$sum  -" ]
}
# lines_of_the_owner <file> <template of the package>: something is set that the template does not have
lines_of_the_owner() {
	[ -n "$(grep -shvE '^[[:space:]]*(#|$)' "$1" | grep -vxF -f <(cat "$2" 2>/dev/null || true))" ]
}

wanted() {
	local p c id f cmds desktop nm=/etc/NetworkManager/system-connections
	cmds="$({ own_files "$TYPED"; HOME=/root bash -c "$TYPED"; } | tr -c 'A-Za-z0-9_.\n-' ' ' | tr -s ' ' '\n' | sort -u)"
	uses() { for c in "${@:2}"; do if [[ $'\n'"$cmds"$'\n' == *$'\n'"$c"$'\n'* ]]; then echo "$1: $c was used in a terminal"; return; fi; done; }
	uses sn0int sn0int; uses gitleaks gitleaks; uses wget wget; uses xclip xclip; uses tmux tmux; uses jq jq
	uses vim-tiny vi vim vim.tiny; uses sqlite3 sqlite3; uses plocate locate plocate; uses ffplay ffplay
	uses apt-file apt-file; uses reportbug reportbug; uses cron crontab; uses lm-sensors sensors; uses easy-rsa easyrsa make-cadir
	uses kali-tweaks kali-tweaks; uses dnsmasq-base dnsmasq

	# somebody's own jobs: a crontab, a changed /etc/crontab, or a file for cron that no package brought
	f="$(unowned /var/spool/cron/crontabs /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.yearly)"
	if changed /etc/crontab cron-daemon-common || changed /etc/crontab cron; then f+="/etc/crontab "; fi
	[ -z "$f" ] || echo "cron: ${f% }"
	if config '^(type=pppoe|\[pppoe\])' "$nm"; then echo "ppp: you have a DSL connection"; fi
	for f in pap-secrets chap-secrets peers/provider; do
		p="$f"
		[ "$f" != peers/provider ] || p=provider.peer
		if lines_of_the_owner "/etc/ppp/$f" "/usr/share/ppp/$p"; then echo "ppp: /etc/ppp/$f"; fi
	done
	f="$({ find /etc/ppp/peers \( -type f -o -type l \) ! -name provider 2>/dev/null || true; } | tr '\n' ' ')"
	[ -z "$f" ] || echo "ppp: ${f% }"
	if config '^type=(gsm|cdma)$' "$nm"; then echo "mobile-broadband-provider-info: you have a mobile broadband connection"; fi
	if config '^method=shared$' "$nm"; then echo "dnsmasq-base: you share a network connection"; fi
	if config '^[[:space:]]*(Entry|Exit|Middle|ExcludeExit|Exclude)Nodes.*\{' /etc/tor; then echo "tor-geoipdb: your Tor settings name countries"; fi

	desktop="$(own_files "$DESKTOP")"
	for p in $(sed -nE 's/^unused (xfce4-.*-plugin)$/\1/p' remove.txt); do
		id="$(dpkg-query -L "$p" 2>/dev/null | sed -nE 's|^/usr/share/xfce4/panel/plugins/(.*)\.desktop$|\1|p')" || true
		[ -n "$id" ] || continue
		if [[ "$desktop" == *"value=\"$id\""* ]]; then echo "$p: it is in a panel"; fi
	done
	for p in gnome:gnome-icon-theme Tango:tango-icon-theme; do
		if grep -qE "name=\"IconThemeName\".*value=\"${p%:*}\"" <<<"$desktop"; then echo "${p#*:}: somebody chose these icons"; fi
	done
}

# without_ia32: this system has 32-bit programs, or is not a PC
without_ia32() { [ "$(dpkg --print-architecture)" != amd64 ] || [ -n "$(dpkg --print-foreign-architectures)" ]; }
# debian_source: prints the package sources that need Debian's keys in trusted.gpg.d, so without a key of their own
# ("Signed-By"), or with one of these files as their key. Whether a source is Debian's says its last Release file,
# whatever the name of the mirror is; without one, the address and the suite. Something unreadable counts as Debian's.
debian_source() {
	/usr/bin/python3 -I - "$KEYS" /etc/apt /var/lib/apt/lists <<'PY' || echo "a package source that could not be read"
import re, sys
from pathlib import Path
keys, etc, lists = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
SUITE = re.compile(r"(oldoldstable|oldstable|stable|testing|unstable|sid|experimental|rc-buggy|buster|bullseye|bookworm|trixie"
                   r"|forky|duke)([-/].*)?")
def entries():
    for f in [etc / "sources.list", *sorted((etc / "sources.list.d").glob("*.list"))]:
        for line in f.read_text("utf-8", "replace").splitlines() if f.is_file() else ():
            m = re.match(r"\s*deb(?:-src)?\s+(?:\[([^\]]*)\]\s*)?([^\s#]+)\s+([^\s#]+)", line)
            if m:
                key = re.search(r"(?i)\bsigned-by\s*=\s*(\S+)", m[1] or "")
                yield key[1] if key else "", m[2], m[3]
    for f in sorted((etc / "sources.list.d").glob("*.sources")):
        text = re.sub(r"(?m)^#.*\n?", "", f.read_text("utf-8", "replace") + "\n")
        for stanza in re.split(r"\n[ \t]*\n", text):
            fields = {k.lower(): v.strip() for k, v in re.findall(r"(?m)^([A-Za-z-]+):((?:.*)(?:\n[ \t]+.*)*)", stanza)}
            if fields.get("enabled", "yes").lower() not in ("no", "false", "without", "off", "disable"):
                for uri in fields.get("uris", "").split():
                    for suite in fields.get("suites", "").split():
                        yield fields.get("signed-by", ""), uri, suite
def debian(uri, suite):
    base = re.sub(r"^[a-z0-9+.-]+:/*", "", uri.rstrip("/")).replace("_", "%5f").replace("~", "%7e").replace("/", "_")
    for name in ("InRelease", "Release"):
        f = lists / f"{base}_dists_{suite.strip('/').replace('/', '_')}_{name}"
        if f.is_file():
            with f.open(encoding="utf-8", errors="replace") as r:
                return bool(re.search(r"(?m)^Origin: Debian[ \t]*$", r.read(8192)))
    return bool(SUITE.fullmatch(suite) or re.search(r"\bdebian\b", uri))
def own(key):       # a file or the key itself; a fingerprint only names one of the keys in trusted.gpg.d
    return "BEGIN PGP" in key or key.startswith("/")
found = {uri for key, uri, suite in entries() if f"{keys}/debian-archive-" in key or not own(key) and debian(uri, suite)}
print("\n".join(sorted(re.sub(r"//[^/@]*@", "//", u) for u in found)), end="")
PY
}

# settings: what "apply" leaves as it is, for the self-test (see ../README)
settings() {
	local f
	f="$(dpkg --print-foreign-architectures | tr '\n' ' ')"
	if [ "$(dpkg --print-architecture)" = amd64 ] && [ -n "$f" ]; then echo "ia32-emulation: packages of another architecture are allowed: ${f% }"; fi
	f="$(debian_source | tr '\n' ' ')"
	[ -z "$f" ] || echo "debian-archive-keys: needed by ${f% }"
}

files() {
	(cd / && find ".$KEYS" -name 'debian-archive-*' 2>/dev/null; find ./usr/lib/*/gstreamer1.0/gstreamer-1.0/gst-ptp-helper 2>/dev/null) \
		| sed 's|^\./||' || true
	printf '%s\n' "${GRUB#/}" "${MASKS[@]#/}"
}

apply() {
	local f
	rm -f /usr/lib/*/gstreamer1.0/gstreamer-1.0/gst-ptp-helper
	if [ -n "$(debian_source)" ]; then echo "note: Debian's archive keys stay accepted, because a package source of yours needs them"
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
		config ' ia32_emulation=' "$GRUB" || echo "note: you changed $GRUB; add ia32_emulation=0 there and run: sudo update-grub"
	fi
}

# after-removal: apt-file is "removed", not "purged" (your changes in /etc stay), but its setting for apt alone would
# go on downloading 90 MB of file lists with every "apt update". apt ignores names that end in ".disabled".
after_removal() {
	local f=/etc/apt/apt.conf.d/50apt-file.conf
	if [ ! -f "$f" ] || [ -x /usr/bin/apt-file ]; then return 0; fi
	if changed "$f" apt-file; then mv -f -- "$f" "$f.disabled"; echo "note: $f is now $f.disabled"
	else rm -f -- "$f"; fi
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
	wanted|settings) "$1" ;;
	after-removal) after_removal ;;
	check|before-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
