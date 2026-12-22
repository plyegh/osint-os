#!/bin/bash
# AppArmor profiles for OSINT OS's own components (HARDENING #47, hook 0920):
#   allow-list, enforce: osint-net, osint-lan-prefixes, osint-gatewayd
#   "allow all" + deny rules, enforce: osint-studio, osint-firefox, osint-ai-agent
# Checks: each profile loaded in enforce mode; the upstream "firefox" profile (same attachment)
# not loaded; running processes carry the intended label; aa-exec probes show the deny rules
# work and the allowed paths still work; no AppArmor denials for the allow-list profiles.
# Probes only open files for reading or with O_APPEND without writing (never change data), and
# only hit explicit (quiet) deny rules, so they leave no DENIED lines in the kernel log.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

PROFILES=(osint-net osint-lan-prefixes osint-gatewayd osint-studio osint-firefox osint-ai-agent)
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
klog="$(journalctl -k -b --no-pager -o cat 2>/dev/null || dmesg 2>/dev/null || true)"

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
# check_running <id> <expected profile> <description> <pid>... ; no pids -> informational PASS
check_running() {
	local id="$1" want="$2" what="$3" pid l bad=""
	shift 3
	if [ "$#" -eq 0 ]; then
		pass "$id" "$what not running (profile loaded; attachment checked when it runs)"
		return
	fi
	for pid in "$@"; do
		l="$(label_of "$pid")"
		case "$l" in
			"$want (enforce)" | "$want//"*" (enforce)") ;;
			*) bad+=" $pid=$l" ;;
		esac
	done
	if [ -z "$bad" ]; then
		pass "$id" "$what: $# process(es) confined by $want"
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
mapfile -t gw < <(pgrep -f -- 'osint_os[.]ai[.]gatewayd' || true)
if [ "${#gw[@]}" -eq 0 ]; then
	warn apparmor.gatewayd "osint-gatewayd not running (no user session yet?) - label not checked"
else
	check_running apparmor.gatewayd osint-gatewayd "osint-gatewayd" "${gw[@]}"
fi
mapfile -t st < <(pgrep -f -- 'osint_os([.]studio[.]server|/studio/shell[.]py)' || true)
check_running apparmor.studio osint-studio "OSINT Studio" "${st[@]}"
mapfile -t ff < <(pids_exe /usr/lib/firefox-esr/firefox-esr)
check_running apparmor.firefox osint-firefox "Firefox ESR" "${ff[@]}"
mapfile -t ai < <(pgrep -u osint-ai 2>/dev/null || true)
check_running apparmor.ai_agent osint-ai-agent "AI agent (user osint-ai)" "${ai[@]}"

# ---- aa-exec probes -------------------------------------------------------------------------
AAX=/usr/bin/aa-exec
home="$(getent passwd "$U" | cut -d: -f6)"
if [ ! -x "$AAX" ] || [ -z "$home" ] || [ ! -d "$home" ]; then
	warn apparmor.probe "skipped: aa-exec or the home of $U missing"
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
	for p in osint-studio osint-firefox osint-ai-agent osint-gatewayd; do
		grep -qx "$p (enforce)" "$pf" && probe "$p" /etc/os-release
	done
	# Firefox and the AI agent must not read case data (directory exists once a case was made)
	if [ -d "$home/cases" ]; then
		for p in osint-firefox osint-ai-agent; do
			grep -qx "$p (enforce)" "$pf" || continue
			if [ "$(rc_of "$p" /usr/bin/ls -A "$home/cases/")" != 0 ]; then
				pass "apparmor.probe.$p.cases" "$home/cases not readable"
			else
				fail "apparmor.probe.$p.cases" "$home/cases readable"
			fi
		done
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

# ---- denials of the allow-list profiles (possible breakage, not an attack) ---------------------
den="$(printf '%s\n' "$klog" | grep 'apparmor="DENIED"' \
	| grep -E 'profile="osint-(net|lan-prefixes|gatewayd)' || true)"
if [ -z "$den" ]; then
	pass apparmor.osint_denials "no AppArmor denials for osint-net/lan-prefixes/gatewayd this boot"
else
	n="$(printf '%s\n' "$den" | wc -l)"
	first="$(printf '%s\n' "$den" | head -n1 | grep -oE '(operation|profile|name|requested_mask)="[^"]*"' | tr '\n' ' ')"
	warn apparmor.osint_denials "${n} denial(s) this boot, first: ${first}"
fi
exit 0
