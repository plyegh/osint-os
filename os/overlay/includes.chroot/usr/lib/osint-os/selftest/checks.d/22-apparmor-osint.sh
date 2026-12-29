#!/bin/bash
# AppArmor profiles for OSINT OS's own components (HARDENING #47, hook 0920):
#   allow-list, enforce: osint-net, osint-lan-prefixes, osint-gatewayd, osint-watch, osint-parser, osint-vdagent,
#     osint-vdagentd (clipboard with the host)
#   "allow all" + deny rules, enforce: osint-studio, osint-firefox, osint-ai-agent, osint-fcitx5,
#     osint-tool, osint-exiftool
#   programs that open downloaded files (more in 74-openers.sh): osint-viewer, osint-archive, osint-metadata, osint-thumbnailer
# timeout: 600
# Checks: each profile loaded in enforce mode; the upstream "firefox" profile (same attachment)
# not loaded; running processes carry the intended label; aa-exec probes show the deny rules
# work and the allowed paths still work; no AppArmor denials for the allow-list profiles.
# Probes only open files for reading or with O_APPEND without writing (never change data), and
# only hit explicit (quiet) deny rules, so they leave no DENIED lines in the kernel log.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

PROFILES=(osint-net osint-lan-prefixes osint-gatewayd osint-watch osint-studio osint-firefox osint-ai-agent osint-fcitx5
	osint-tool osint-exiftool osint-parser osint-viewer osint-archive osint-metadata osint-thumbnailer osint-vdagent osint-vdagentd)
U=osint
UNIT=/usr/lib/systemd/user/osint-gatewayd.service

missing=()
for p in "${PROFILES[@]}"; do
	[ -f "/etc/apparmor.d/$p" ] || missing+=("$p")
done
if [ "${#missing[@]}" -eq 0 ]; then
	pass apparmor.osint_files "${#PROFILES[@]} profiles in /etc/apparmor.d"
else
	fail apparmor.osint_files "missing: ${missing[*]}"
fi

if grep -qx 'AppArmorProfile=-osint-gatewayd' "$UNIT" 2>/dev/null; then
	pass apparmor.gatewayd_unit "$UNIT attaches osint-gatewayd"
else
	fail apparmor.gatewayd_unit "$UNIT has no AppArmorProfile=-osint-gatewayd (gateway would run unconfined)"
fi

if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" != "Y" ]; then
	fail apparmor.osint_profiles "AppArmor not enabled: OSINT OS components run unconfined"
	exit 0
fi
needs_root apparmor.osint_profiles || exit 0
pf=/sys/kernel/security/apparmor/profiles
if [ ! -r "$pf" ]; then
	fail apparmor.osint_profiles "$pf unreadable"
	exit 0
fi

# ---- the real helpers still work under their profiles ----------------------------------------
if out="$(timeout 20 /usr/lib/osint-os/osint-net status --json 2>&1)"; then
	pass apparmor.osint_net_runs "osint-net status ok under its profile"
else
	fail apparmor.osint_net_runs "osint-net status failed: $(printf '%s' "$out" | tail -n1 | cut -c1-200)"
fi
if out="$(timeout 20 /usr/lib/osint-os/lan-prefixes 2>&1)"; then
	pass apparmor.lan_prefixes_runs "lan-prefixes ok under its profile"
else
	fail apparmor.lan_prefixes_runs "lan-prefixes failed: $(printf '%s' "$out" | tail -n1 | cut -c1-200)"
fi

# Kernel log after the helper runs above (their denials count) and BEFORE the aa-exec probes
# below (which only hit quiet deny rules anyway).
klog="$(kernel_log)" || klog=""

for p in "${PROFILES[@]}"; do
	if grep -qx "$p (enforce)" "$pf"; then
		pass "apparmor.profile.$p" "loaded, enforce"
	elif grep -q "^$p (" "$pf"; then
		fail "apparmor.profile.$p" "loaded in the wrong mode: $(grep "^$p (" "$pf" | head -n1)"
	else
		fail "apparmor.profile.$p" "not loaded"
	fi
done

# Upstream firefox profile: same attachment as osint-firefox -> conflicting attachments.
if grep -q '^firefox (' "$pf"; then
	fail apparmor.firefox_upstream "upstream 'firefox' profile loaded next to osint-firefox (attachment conflict)"
elif [ -L /etc/apparmor.d/disable/firefox ] || [ ! -e /etc/apparmor.d/firefox ]; then
	pass apparmor.firefox_upstream "upstream 'firefox' profile disabled"
else
	warn apparmor.firefox_upstream "upstream 'firefox' profile not loaded but not disabled either"
fi

# ---- labels of running processes ----------------------------------------------------------
label_of() { # <pid> -> AppArmor label ("unconfined", "osint-studio (enforce)", ...)
	local l
	l="$(tr -d '\0' <"/proc/$1/attr/apparmor/current" 2>/dev/null)" \
		|| l="$(tr -d '\0' <"/proc/$1/attr/current" 2>/dev/null)" || l="?"
	printf '%s\n' "$l"
}
# check_running <id> <expected profile> <description> <pid>... ; no pids -> SKIP (nothing was checked)
check_running() {
	local id="$1" want="$2" what="$3" pid l bad="" n=0
	shift 3
	if [ "$#" -eq 0 ]; then
		skip "$id" "$what not running: attachment not checked"
		return
	fi
	for pid in "$@"; do
		l="$(label_of "$pid")"
		[ -d "/proc/$pid" ] || continue   # ended while we looked (the wizard restarts fcitx5)
		n=$((n + 1))
		case "$l" in
			"$want (enforce)" | "$want//"*" (enforce)") ;;
			*) bad+=" $pid=$l" ;;
		esac
	done
	if [ "$n" -eq 0 ]; then
		skip "$id" "$what ended during the check"
	elif [ -z "$bad" ]; then
		pass "$id" "$what: $n process(es) confined by $want"
	else
		fail "$id" "$what not confined by $want:$bad"
	fi
}
pids_exe() { # <path> -> pids whose executable is <path>
	local d
	for d in /proc/[0-9]*; do
		[ "$(readlink "$d/exe" 2>/dev/null)" = "$1" ] && printf '%s\n' "${d#/proc/}"
	done
	return 0
}
# The gateway starts with the user's session: give it 30 s, then "not running" is a failure (0.3.0
# shipped with a gateway that crashed at every start).
uid="$(id -u "$U" 2>/dev/null)"
user_active() { [ -n "$uid" ] && systemctl is-active --quiet "user@${uid}.service" 2>/dev/null; }
gw=()
for _ in $(seq 1 30); do
	mapfile -t gw < <(pgrep -f -- 'osint_os[.]ai[.]gatewayd' || true)
	if [ "${#gw[@]}" -gt 0 ] && [ -S "/run/osint-gw/${uid}/gateway.sock" ]; then break; fi
	user_active || break
	sleep 1
done
# 0 if user $1 can connect to the gateway's socket (nothing is sent)
gw_connect() {
	timeout 20 runuser -u "$1" -- /usr/bin/python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1])' "/run/osint-gw/${uid}/gateway.sock" 2>/dev/null
}
if ! user_active; then
	skip apparmor.gatewayd "no session of $U: the AI gateway is not started"
	skip osint.gateway "no session of $U"
elif [ "${#gw[@]}" -eq 0 ]; then
	fail apparmor.gatewayd "osint-gatewayd is not running although $U is logged in"
	fail osint.gateway "not running: $(systemctl --user -M "$U@" show -p ActiveState,SubState,Result,NRestarts osint-gatewayd.service 2>/dev/null | tr '\n' ' ')"
else
	check_running apparmor.gatewayd osint-gatewayd "osint-gatewayd" "${gw[@]}"
	if gw_connect "$U" && gw_connect osint-ai && ! gw_connect nobody; then
		pass osint.gateway "socket answers $U and osint-ai, refuses other users"
	else
		fail osint.gateway "socket /run/osint-gw/${uid}/gateway.sock: wrong access for $U / osint-ai / nobody"
	fi
fi
mapfile -t st < <(pgrep -f -- 'osint_os([.]studio[.]server|/studio/shell[.]py)' || true)
check_running apparmor.studio osint-studio "OSINT Studio" "${st[@]}"
wait_desktop
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do     # it starts a little after the session; the wizard restarts it
	mapfile -t fx < <(pids_exe /usr/bin/fcitx5)
	{ [ "${#fx[@]}" -eq 0 ] && pgrep -x xfce4-session >/dev/null; } || break
	sleep 5
done
check_running apparmor.fcitx5 osint-fcitx5 "Hangul input (fcitx5)" "${fx[@]}"
mapfile -t ff < <(pids_exe /usr/lib/firefox-esr/firefox-esr)
check_running apparmor.firefox osint-firefox "Firefox ESR" "${ff[@]}"
mapfile -t ai < <(pgrep -u osint-ai 2>/dev/null || true)
check_running apparmor.ai_agent osint-ai-agent "AI agent (user osint-ai)" "${ai[@]}"
# Clipboard with the host: only when the user turned it on (80-privacy.sh says so).
mapfile -t vd < <(pids_exe /usr/sbin/spice-vdagentd)
mapfile -t va < <(pids_exe /usr/bin/spice-vdagent)
[ "${#vd[@]}" -eq 0 ] || check_running apparmor.vdagentd osint-vdagentd "clipboard daemon" "${vd[@]}"
[ "${#va[@]}" -eq 0 ] || check_running apparmor.vdagent osint-vdagent "clipboard agent of the session" "${va[@]}"

# The agent is started in a PID namespace of its own (ai/launch): the investigator's command lines name persons.
box="$(sed -n 's#^exec \(/usr/bin/bwrap .*\) -- /usr/bin/env .*#\1#p' /usr/lib/osint-os/ai/launch 2>/dev/null)"
if [ -z "$box" ] || ! getent passwd osint-ai >/dev/null; then
	fail osint.ai_private_pids "/usr/lib/osint-os/ai/launch does not use a PID namespace, or user osint-ai is missing"
else
	# shellcheck disable=SC2086 # our own fixed words
	seen="$(cd / && timeout 20 runuser -u osint-ai -- /usr/bin/aa-exec -p osint-ai-agent -- $box -- /usr/bin/ps -e -o user= 2>&1 | sort -u | tr '\n' ' ')"
	if [ "$seen" = "osint-ai " ]; then
		pass osint.ai_private_pids "AI agents see only their own processes"
	else
		fail osint.ai_private_pids "an AI agent sees processes of: ${seen:0:200}"
	fi
fi

# ---- aa-exec probes -------------------------------------------------------------------------
AAX=/usr/bin/aa-exec
home="$(getent passwd "$U" | cut -d: -f6)"
if [ ! -x "$AAX" ] || [ -z "$home" ] || [ ! -d "$home" ]; then
	skip apparmor.probe "not possible: aa-exec or the home of $U missing"
else
	rc_of() { timeout 10 "$AAX" -p "$1" -- "${@:2}" >/dev/null 2>&1; echo $?; }
	cred=""
	for c in "$home/.ssh" "$home/.gnupg" "$home/.local/share/keyrings"; do
		if [ -d "$c" ]; then cred="$c"; break; fi
	done
	rcfile="$home/.bashrc"
	[ -f "$rcfile" ] || rcfile=""
	# probe <profile> <readable file that must stay readable>
	probe() {
		local p="$1" ok="$2" r detail=() bad=0
		r="$(rc_of "$p" /usr/bin/cat "$ok")"
		if [ "$r" = 0 ]; then detail+=("read $ok ok"); else detail+=("read $ok FAILED rc=$r"); bad=1; fi
		if [ -n "$rcfile" ]; then
			# O_APPEND open, nothing written: denied by deny-persistence
			# shellcheck disable=SC2016 # $1 expands in the probed shell
			r="$(rc_of "$p" /bin/sh -c ': >>"$1"' sh "$rcfile")"
			if [ "$r" != 0 ]; then detail+=("append ${rcfile#"$home"/} denied"); else detail+=("append ${rcfile#"$home"/} ALLOWED"); bad=1; fi
		fi
		if [ -n "$cred" ]; then
			r="$(rc_of "$p" /usr/bin/ls -A "$cred/")"
			if [ "$r" != 0 ]; then detail+=("list ${cred#"$home"/} denied"); else detail+=("list ${cred#"$home"/} ALLOWED"); bad=1; fi
		fi
		if [ "$bad" -eq 0 ]; then
			pass "apparmor.probe.$p" "${detail[*]}"
		else
			fail "apparmor.probe.$p" "${detail[*]}"
		fi
	}
	for p in osint-studio osint-firefox osint-ai-agent osint-gatewayd osint-watch osint-fcitx5; do
		grep -qx "$p (enforce)" "$pf" && probe "$p" /etc/os-release
	done
	# Cookies and sessions of the browser: ~/.mozilla, and ~/.config/mozilla for profiles made by Firefox 147 or newer.
	for p in osint-studio osint-gatewayd osint-watch osint-fcitx5; do
		grep -qx "$p (enforce)" "$pf" || continue
		seen=() open=()
		for d in "$home/.mozilla" "$home/.config/mozilla"; do
			[ -d "$d" ] || continue
			seen+=("${d#"$home"/}")
			[ "$(rc_of "$p" /usr/bin/ls -A "$d/")" != 0 ] || open+=("${d#"$home"/}")
		done
		if [ "${#seen[@]}" -eq 0 ]; then
			skip "apparmor.probe.$p.browser" "no Firefox profile yet"
		elif [ "${#open[@]}" -eq 0 ]; then
			pass "apparmor.probe.$p.browser" "cannot read ${seen[*]}"
		else
			fail "apparmor.probe.$p.browser" "can read ${open[*]}"
		fi
	done
	# Nothing confined plants a unit or a D-Bus service that then runs outside the profile (0.6.0 review M1), nor
	# renames the directories they are in. Changes nothing: a new empty file is deleted again, and the directories
	# get the mode they have (the same right as a rename, which would log a denied "read" for an allow-list).
	# Prints what was possible; without a profile that must be everything.
	plant() { # [aa-exec -p <profile> --]
		timeout 20 "$@" /usr/bin/python3 -I -c '
import os, stat, sys
home, run = sys.argv[1:]
def new(d):
    p = d + "/.osint-probe"
    os.close(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    os.unlink(p)
tests = [(new, d) for d in (f"{run}/systemd", f"{run}/systemd/user", f"{run}/dbus-1/services", f"{home}/.config/systemd",
                            f"{home}/.local/share/dbus-1") if os.path.isdir(d)]
tests += [(lambda d: os.chmod(d, stat.S_IMODE(os.stat(d).st_mode)), f"{home}/{d}") for d in (".config", ".local", ".local/share")]
can = []
for test, d in tests:
    try:
        test(d)
        can.append(d)
    except PermissionError:
        pass
print(len(tests), len(can), *can)' "$home" "/run/user/${uid}" 2>&1 | tail -n 1
	}
	read -r all can _ < <(plant)
	for p in osint-studio osint-firefox osint-gatewayd osint-watch osint-fcitx5; do
		grep -qx "$p (enforce)" "$pf" || continue
		out="$(plant "$AAX" -p "$p" --)"
		if [ "$all" != "$can" ]; then
			fail "apparmor.probe.$p.units" "the probe does not work: ${all} ${can}"
		elif [ "$out" = "$all 0" ]; then
			pass "apparmor.probe.$p.units" "start-up directories closed (${all} places)"
		else
			fail "apparmor.probe.$p.units" "can write or change: ${out:0:300}"
		fi
	done
	# Firefox and the AI agent must not read case data (directory exists once a case was made)
	if [ -d "$home/cases" ]; then
		for p in osint-firefox osint-ai-agent osint-fcitx5; do
			grep -qx "$p (enforce)" "$pf" || continue
			if [ "$(rc_of "$p" /usr/bin/ls -A "$home/cases/")" != 0 ]; then
				pass "apparmor.probe.$p.cases" "$home/cases not readable"
			else
				fail "apparmor.probe.$p.cases" "$home/cases readable"
			fi
		done
	fi
	# Input method (review M-4): programs that parse hostile data cannot give it settings or add-ons,
	# and it maps no code from places a user process can write to.
	for p in osint-firefox osint-studio; do
		grep -qx "$p (enforce)" "$pf" || continue
		probe_dir=""
		for d in "$home/.config/fcitx5" "$home/.local/share/fcitx5"; do
			if [ -d "$d" ]; then probe_dir="$d"; break; fi
		done
		if [ -z "$probe_dir" ]; then
			skip "apparmor.probe.$p.input" "no fcitx5 directory in $home yet"
			continue
		fi
		out="$(timeout 10 "$AAX" -p "$p" -- /usr/bin/touch "$probe_dir/.osint-probe" 2>&1)" && out=ALLOWED
		rm -f "$probe_dir/.osint-probe"
		case "$out" in
			*"Permission denied"*) pass "apparmor.probe.$p.input" "input method settings not writable" ;;
			*) fail "apparmor.probe.$p.input" "input method settings: ${out:-no answer}" ;;
		esac
	done
	if grep -qx "osint-fcitx5 (enforce)" "$pf" && [ -s "$rcfile" ]; then
		map() { timeout 10 "$AAX" -p osint-fcitx5 -- /usr/bin/python3 -I -c '
import mmap, sys
with open(sys.argv[1], "rb") as f:
    mmap.mmap(f.fileno(), 0, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_EXEC)' "$1" >/dev/null 2>&1; }
		if map /etc/os-release && ! map "$rcfile"; then
			pass apparmor.probe.osint-fcitx5.code "no code from the home directory"
		else
			fail apparmor.probe.osint-fcitx5.code "code from the home directory can be loaded (or the probe does not work)"
		fi
	fi
	# Clipboard with the host: both programs load under their profiles (-h only prints its help), nothing else runs in there.
	# "su" is a quiet deny rule of the agent's profile, so the attempt leaves no line in the log.
	if grep -qx "osint-vdagent (enforce)" "$pf" && grep -qx "osint-vdagentd (enforce)" "$pf"; then
		r1="$(rc_of osint-vdagent /usr/bin/spice-vdagent -h)" r2="$(rc_of osint-vdagentd /usr/sbin/spice-vdagentd -h)"
		# env gets in from outside, by aa-exec; what counts is that it cannot start su from in there
		r3="$(rc_of osint-vdagent /usr/bin/env /usr/bin/su --version)" r4=0
		/usr/bin/env /usr/bin/su --version >/dev/null 2>&1 || r4=$?
		if [ "$r1 $r2 $r4" = "0 0 0" ] && [ "$r3" != 0 ]; then
			pass apparmor.probe.osint-vdagent "agent and daemon start, no other program does"
		else
			fail apparmor.probe.osint-vdagent "agent -h rc=$r1, daemon -h rc=$r2, su rc=$r3 (without the profile rc=$r4) (want 0, 0, non-zero, 0)"
		fi
	fi
	# Root helper: works (firewall readable), but no home directory access even as root.
	if grep -qx "osint-net (enforce)" "$pf"; then
		r1="$(rc_of osint-net /usr/sbin/nft list table inet osint)"
		r2=1
		[ -z "$rcfile" ] || r2="$(rc_of osint-net /usr/bin/cat "$rcfile")"
		if [ "$r1" = 0 ] && [ "$r2" != 0 ]; then
			pass apparmor.probe.osint-net "nft list ok, home not readable"
		else
			fail apparmor.probe.osint-net "nft list rc=$r1, read ${rcfile:-<no file>} rc=$r2 (want 0 / non-zero)"
		fi
	fi
fi

# ---- denials of the allow-list profiles ---------------------------------------------------------
# These profiles list everything the helpers need, so a denial is a bug in the profile or an
# attack; both are failures (a denied bind() kept Tor from starting in 0.2.0 and 0.3.0). 73-watch.sh looks at
# osint-watch once more after it started the programs of the daily check (apparmor.watch_denials), 95-tools.sh at
# osint-parser (apparmor.parser_denials). Not osint-vdagent: GTK looks for themes and modules in many places, and does
# without what it is refused.
klog+="
$(kernel_log | tail -n 4000)"
den="$(printf '%s\n' "$klog" | grep 'apparmor="DENIED"' \
	| grep -E 'profile="osint-(net|lan-prefixes|gatewayd|watch|parser|vdagentd)' || true)"
if [ -z "${klog//[[:space:]]/}" ]; then
	fail apparmor.osint_denials "the kernel log cannot be read: denials would not be noticed"
elif [ -z "$den" ]; then
	pass apparmor.osint_denials "no AppArmor denials for osint-net, osint-lan-prefixes, osint-gatewayd (AI gateway), osint-watch (daily check), osint-parser (codes, signatures) and osint-vdagentd (clipboard) this boot"
else
	den="$(printf '%s\n' "$den" | sort -u)"
	n="$(printf '%s\n' "$den" | wc -l)"
	first="$(printf '%s\n' "$den" | head -n1 | grep -oE '(operation|profile|name|requested_mask)="[^"]*"' | tr '\n' ' ')"
	fail apparmor.osint_denials "${n} denial(s) this boot (osint-net, osint-lan-prefixes, osint-gatewayd, osint-watch, osint-parser or osint-vdagentd), first: ${first}"
fi
exit 0
