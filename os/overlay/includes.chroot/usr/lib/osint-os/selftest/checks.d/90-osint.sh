#!/bin/bash
# OSINT OS runtime pieces: engine CLI, osint-net, network-mode state.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

if command -v osint >/dev/null 2>&1; then
	if v="$(timeout 20 osint --version 2>&1 | head -n1)"; then
		pass osint.cli "$v"
	else
		fail osint.cli "osint --version failed: $v"
	fi
else
	warn osint.cli "osint CLI not installed"
fi
# Also where PATH has no /usr/local/bin: "sudo osint", a root terminal (/usr/bin/osint).
if v="$(cd / && timeout 20 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin osint --version 2>&1 | head -n1)" && [[ "$v" == osint-os\ * ]]; then
	pass osint.cli_sudo "$v"
else
	fail osint.cli_sudo "not found with the PATH of sudo: $v"
fi

# Text extraction (media.document_text, media.ocr): programs and language data.
missing=""
for b in pdftotext tesseract ffmpeg; do
	command -v "$b" >/dev/null 2>&1 || missing="$missing $b"
done
have="$(timeout 20 tesseract --list-langs 2>&1)" || true
for l in eng kor jpn chi_sim chi_tra rus ukr ara; do
	grep -qx "$l" <<<"$have" || missing="$missing language:$l"
done
if [ -z "$missing" ]; then
	pass osint.text_tools "pdftotext, ffmpeg, tesseract (eng kor jpn chi_sim chi_tra rus ukr ara)"
else
	fail osint.text_tools "missing:$missing"
fi

N=/usr/lib/osint-os/osint-net
if [ -x "$N" ] && [ "$(stat -c '%a %U' "$N")" = "755 root" ]; then
	pass osint.net_tool "$N 0755 root"
else
	fail osint.net_tool "$N missing or wrong permissions"
fi
case "$(head -c 16 /run/osint-os/net-mode 2>/dev/null | tr -cd 'a-z-')" in
	direct|tor|tor-strict) pass osint.net_mode "$(head -c 16 /run/osint-os/net-mode | tr -cd 'a-z-')" ;;
	*) fail osint.net_mode "/run/osint-os/net-mode missing or invalid" ;;
esac

# Weekly security watch (HARDENING #42): timer enabled, service unit sandboxed.
st="$(unit_enabled_state osint-secwatch.timer)"
case "$st" in
	enabled|enabled-runtime) pass osint.secwatch_timer "osint-secwatch.timer ${st}" ;;
	*) fail osint.secwatch_timer "osint-secwatch.timer ${st} (expected enabled)" ;;
esac
if [ "$(systemctl show -p DynamicUser --value osint-secwatch.service 2>/dev/null)" = "yes" ]; then
	pass osint.secwatch_sandbox "runs as a DynamicUser"
else
	fail osint.secwatch_sandbox "osint-secwatch.service is not sandboxed as a DynamicUser"
fi
# Not on live boots (RAM overlay), and the root apt-get step only through the fixed helper that
# skips Tor modes (HARDENING #42).
if grep -qx 'ConditionPathExists=!/run/live/medium' /etc/systemd/system/osint-secwatch.timer 2>/dev/null; then
	pass osint.secwatch_live "timer skipped on live boots (manual start still possible)"
else
	fail osint.secwatch_live "osint-secwatch.timer runs on live boots (ConditionPathExists=!/run/live/medium missing)"
fi
A=/usr/lib/osint-os/secwatch-apt-update
U=/etc/systemd/system/osint-secwatch.service
if [ "$(stat -c '%a %U %G' "$A" 2>/dev/null)" = "755 root root" ] \
	&& [ "$(grep -c '^ExecStartPre=' "$U" 2>/dev/null)" = 1 ] \
	&& grep -qx "ExecStartPre=-+${A}" "$U"; then
	pass osint.secwatch_apt "root step is ${A} (Tor modes: through Tor only)"
else
	fail osint.secwatch_apt "osint-secwatch.service does not use ${A} (0755 root) for apt-get update"
fi

# Locks of the root helpers: who can open one can hold it and stop updates and installs.
bad=()
for f in /run/osint-os/.*.lock /run/osint-os*.lock; do
	[ -e "$f" ] || continue
	[ "$(stat -c '%a %U' "$f")" = "600 root" ] || bad+=("$f ($(stat -c '%a %U' "$f"))")
done
for f in install-tool osint-update osint-net lan-prefixes; do
	grep -qE '^\s*umask 077; exec 9>"[^"]+"; umask 022$' "/usr/lib/osint-os/$f" || bad+=("$f makes a lock that others can open")
done
if [ "${#bad[@]}" -eq 0 ]; then
	pass osint.locks "only root can open the locks of installs, updates and network changes"
else
	fail osint.locks "${bad[*]}"
fi

# An update that was cut off (power, kill) keeps this backup; its next start puts the old version back.
if [ -e /var/lib/osint-os/update-backup ]; then
	fail update.finished "an update did not end: run the same update command again (docs/INSTALL.md, section 5)"
else
	pass update.finished "no update was cut off"
fi
