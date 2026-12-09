#!/bin/bash
# AppArmor enabled and profiles in enforce mode.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = "Y" ]; then
	pass apparmor.enabled "kernel LSM active"
else
	fail apparmor.enabled "AppArmor is not enabled in the kernel"
	exit 0
fi

if systemctl is-active --quiet apparmor.service 2>/dev/null; then
	pass apparmor.service "active"
else
	cond="$(systemctl show -p ConditionResult --value apparmor.service 2>/dev/null || true)"
	fail apparmor.service "apparmor.service is not active (ConditionResult=${cond:-unknown})"
fi

# Kali's unit skips live/overlayfs boots; our drop-in resets that condition (HARDENING #20).
D=/etc/systemd/system/apparmor.service.d/osint-live.conf
if grep -qx 'ConditionPathExists=' "$D" 2>/dev/null && grep -qx 'ConditionSecurity=apparmor' "$D"; then
	pass apparmor.live_dropin "live-boot condition reset ($D)"
else
	fail apparmor.live_dropin "$D missing or changed: profiles are not loaded on live boots"
fi

needs_root apparmor.profiles || exit 0
pf=/sys/kernel/security/apparmor/profiles
if [ ! -r "$pf" ]; then
	fail apparmor.profiles "$pf unreadable"
	exit 0
fi
enforce="$(grep -c '(enforce)$' "$pf" || true)"
complain="$(grep -c '(complain)$' "$pf" || true)"
if [ "${enforce:-0}" -ge 3 ]; then
	pass apparmor.profiles "${enforce} enforced, ${complain} complain"
else
	fail apparmor.profiles "only ${enforce:-0} profiles enforced (${complain} complain)"
fi

# Profiles OSINT OS enforces on purpose (see hooks/0920-osint-apparmor.hook.chroot).
check_profile() { # <id> <profile name> <required: 1|0>
	if grep -qx "$2 (enforce)" "$pf"; then
		pass "$1" "$2 enforced"
	elif [ "$3" -eq 1 ]; then
		fail "$1" "$2 not loaded in enforce mode"
	else
		warn "$1" "$2 not loaded in enforce mode"
	fi
}
[ -e /etc/apparmor.d/system_tor ] && check_profile apparmor.tor system_tor 1
[ -e /etc/apparmor.d/bin.ping ] && check_profile apparmor.ping ping 0
[ -e /etc/apparmor.d/usr.sbin.traceroute ] && check_profile apparmor.traceroute traceroute 0
exit 0
