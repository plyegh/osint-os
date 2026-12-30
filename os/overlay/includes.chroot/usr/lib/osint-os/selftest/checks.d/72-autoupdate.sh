#!/bin/bash
# Automatic security updates (HARDENING #44): osint-autoupdate.timer enabled, installed systems
# only, the service sandboxed and running the fixed helper; apt's own periodic jobs off.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

S=osint-autoupdate.service
T=osint-autoupdate.timer
SF=/etc/systemd/system/$S
TF=/etc/systemd/system/$T
H=/usr/lib/osint-os/autoupdate

st="$(unit_enabled_state "$T")"
case "$st" in
	enabled|enabled-runtime) pass osint.autoupdate_timer "$T ${st}" ;;
	*) fail osint.autoupdate_timer "$T ${st} (expected enabled)" ;;
esac

if grep -qx 'ConditionPathExists=!/run/live/medium' "$TF" 2>/dev/null \
	&& grep -qx 'ConditionPathExists=!/run/live/medium' "$SF" 2>/dev/null; then
	pass osint.autoupdate_live "installed systems only (skipped on live boots)"
else
	fail osint.autoupdate_live "$T / $S lack ConditionPathExists=!/run/live/medium"
fi

if [ "$(stat -c '%a %U %G' "$H" 2>/dev/null)" = "755 root root" ] \
	&& [ "$(grep -c '^ExecStart' "$SF" 2>/dev/null)" = 1 ] && grep -qx "ExecStart=${H}" "$SF"; then
	pass osint.autoupdate_helper "$S runs $H (0755 root, no arguments)"
else
	fail osint.autoupdate_helper "$S does not run exactly $H (0755 root)"
fi

# Effective sandbox (systemctl show includes drop-ins, so a weakening override is caught).
bad=()
for p in NoNewPrivileges ProtectHome PrivateTmp ProtectKernelLogs ProtectControlGroups \
	LockPersonality RestrictRealtime; do
	v="$(systemctl show -p "$p" --value "$S" 2>/dev/null)"
	[ "$v" = yes ] || bad+=("${p}=${v:-?}")
done
caps="$(systemctl show -p CapabilityBoundingSet --value "$S" 2>/dev/null)"
if [ -z "$caps" ]; then
	bad+=("CapabilityBoundingSet unreadable")
else
	for c in cap_sys_module cap_sys_boot cap_sys_time cap_net_admin cap_net_raw cap_sys_ptrace cap_bpf; do
		case " $caps " in *" $c "*) bad+=("$c kept") ;; esac
	done
fi
[ -n "$(systemctl show -p SystemCallFilter --value "$S" 2>/dev/null)" ] || bad+=("no SystemCallFilter")
grep -qx 'RestrictNamespaces=yes' "$SF" 2>/dev/null || bad+=("RestrictNamespaces not yes")
grep -qx 'SystemCallFilter=~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap' "$SF" 2>/dev/null \
	|| bad+=("SystemCallFilter deny list changed (must keep @reboot @module)")
dropins="$(systemctl show -p DropInPaths --value "$S" 2>/dev/null)"
if [ "${#bad[@]}" -eq 0 ]; then
	pass osint.autoupdate_sandbox "NoNewPrivileges, ProtectHome, PrivateTmp, no module/reboot/clock/ptrace/net-admin"
else
	fail osint.autoupdate_sandbox "${bad[*]}"
fi
if [ -n "$dropins" ]; then
	warn osint.autoupdate_dropins "$S has drop-ins: $dropins"
fi

# apt's periodic jobs: masked and disabled in apt.conf (they ignore the network mode and
# would full-upgrade blindly; unattended-upgrades is not shipped).
for u in apt-daily.timer apt-daily-upgrade.timer; do
	st="$(unit_enabled_state "$u")"
	case "$st" in
		masked|masked-runtime) pass "service.${u}" "masked (replaced by $T)" ;;
		not-found) pass "service.${u}" "not installed" ;;
		*) fail "service.${u}" "${st} (expected masked: apt-daily ignores the network mode)" ;;
	esac
done
if apt-config dump 2>/dev/null | grep -qx 'APT::Periodic::Enable "0";'; then
	pass apt.periodic_off "APT::Periodic::Enable 0"
else
	fail apt.periodic_off "APT::Periodic::Enable is not 0"
fi
if [ -e /usr/bin/unattended-upgrade ]; then
	warn apt.unattended_upgrades "unattended-upgrades is installed (not used by OSINT OS; APT::Periodic keeps it off)"
fi

# Last run (installed systems): problems are WARNs (offline machines are normal), shown by
# `osint doctor`; the login notification (secwatch-notify) tells the user too.
if [ -e /run/live/medium ]; then
	pass osint.autoupdate_status "live system: automatic updates not used"
else
	ST=/var/lib/osint-autoupdate/status
	if [ ! -r "$ST" ]; then
		if [ "$(cut -d. -f1 /proc/uptime)" -lt 10800 ]; then info osint.autoupdate_status "first run is due within 3 hours after the start"
		else warn osint.autoupdate_status "no run recorded ($ST)"; fi
	else
		res="$(sed -n 's/^result=//p' "$ST" | head -n1 | tr -cd 'a-z-')"
		age=$(( ($(date +%s) - $(stat -c %Y "$ST")) / 86400 ))
		case "$res" in
			install-failed|plan-refused|apt-update-failed|download-failed)
				warn osint.autoupdate_status "last run: ${res} (${age} d ago): run 'osint update'" ;;
			*)
				if [ "$age" -gt 7 ]; then warn osint.autoupdate_status "last run ${age} days ago (${res})"
				else pass osint.autoupdate_status "last run: ${res} (${age} d ago)"; fi ;;
		esac
		# age of the last refresh that worked, whatever the last run did
		ok="$(sed -n 's/^last_success=//p' "$ST" | head -n1 | tr -cd '0-9TZ:-')"
		said="last successful security update"
		if [ -z "$ok" ]; then	# none yet: since the installation
			ok="$(stat -c %w /etc/machine-id 2>/dev/null | grep '^[0-9]')"
			said="no security update yet, installed"
		fi
		okd=$(( ($(date +%s) - $(date -u -d "${ok:-1970-01-01}" +%s 2>/dev/null || echo 0)) / 86400 ))
		if [ "$okd" -gt 30 ]; then fail osint.autoupdate_age "no successful security update for more than 30 days: run 'osint update'"
		elif [ "$okd" -gt 7 ]; then warn osint.autoupdate_age "${said} ${okd} days ago"
		else pass osint.autoupdate_age "${said} ${okd} day(s) ago"; fi
	fi
	# Kali's index has no expiry date, so a mirror that stopped updating is not noticed by apt.
	rel="$(find /var/lib/apt/lists -maxdepth 1 -name '*kali-rolling_InRelease' 2>/dev/null | head -n1)"
	if [ -n "$rel" ]; then
		d="$(sed -n 's/^Date: //p' "$rel" 2>/dev/null | head -n1)"
		rd=$(( ($(date +%s) - $(date -u -d "$d" +%s 2>/dev/null || echo 0)) / 86400 ))
		if [ "$rd" -gt 14 ]; then warn apt.index_age "the package index is ${rd} days old: the mirror may be stale"
		else pass apt.index_age "package index ${rd} day(s) old"; fi
	fi
	if [ -e /run/reboot-required ]; then
		warn osint.reboot_required "security updates installed; restart to apply them"
	fi
fi
