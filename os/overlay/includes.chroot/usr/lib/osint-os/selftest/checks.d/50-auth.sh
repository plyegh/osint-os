#!/bin/bash
# Live user / sudo / polkit: no passwordless root; password policy; umask.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
U=osint

if ! getent passwd "$U" >/dev/null; then
	fail auth.user "user $U missing"
else
	pass auth.user "$U exists (uid $(id -u "$U"))"
fi

if needs_root auth.sudo_nopasswd; then
	# Every active NOPASSWD rule must be the osint-net safe alias (files with '.'/'~' are ignored by sudo).
	bad=()
	for f in /etc/sudoers /etc/sudoers.d/*; do
		[ -f "$f" ] || continue
		b="$(basename "$f")"
		case "$b" in *.*|*~) [ "$f" = /etc/sudoers ] || continue ;; esac
		while IFS= read -r l; do
			case "$l" in \#*|"") continue ;; esac
			if [ "$f" = /etc/sudoers.d/osint-net ] && [[ "$l" =~ NOPASSWD:\ OSINT_NET_SAFE$ ]]; then continue; fi
			bad+=("${f}: ${l}")
		done < <(grep -h 'NOPASSWD' "$f" 2>/dev/null | sed 's/^[[:space:]]*//')
	done
	if [ "${#bad[@]}" -eq 0 ]; then
		pass auth.sudo_nopasswd "no NOPASSWD rules besides osint-net (status/strict/deny)"
	else
		fail auth.sudo_nopasswd "${bad[*]}"
	fi
	if sudo -l -U "$U" 2>/dev/null | grep -Eq 'NOPASSWD: *ALL'; then
		fail auth.sudo_effective "$U has NOPASSWD: ALL"
	else
		pass auth.sudo_effective "$U needs a password for sudo"
	fi
	if grep -qx "$U ALL=(ALL:ALL) ALL" /etc/sudoers.d/live 2>/dev/null && grep -q 'use_pty' /etc/sudoers.d/live; then
		pass auth.sudoers_live "password-protected sudo + use_pty"
	else
		warn auth.sudoers_live "/etc/sudoers.d/live not written by 9990-osint-hardening"
	fi
	for f in /etc/sudoers.d/osint-net /etc/sudoers.d/live; do
		[ -e "$f" ] || continue
		m="$(stat -c '%a %U %G' "$f")"
		if [ "$m" = "440 root root" ]; then pass "auth.perms.$(basename "$f")" "$m"; else fail "auth.perms.$(basename "$f")" "$m"; fi
	done
	if visudo -cq >/dev/null 2>&1; then pass auth.sudoers_syntax "visudo -c ok"; else fail auth.sudoers_syntax "visudo -c failed"; fi
	h="$(getent shadow "$U" | cut -d: -f2)"
	# shellcheck disable=SC2016 # literal crypt hash of the public default password
	if [ -z "$h" ]; then
		warn auth.default_password "no shadow entry for $U"
	elif [ "$h" = '$6$osintOSliveUser1$Ut1vsKOGv1ghddQe6MxsnSyQ2aLx8ImIg1a.ScnZAJGSDX/huM8lD8j0TZfDkT3i2GhoNt7nY.IH5FoXIQQIa0' ]; then
		warn auth.default_password "default live password still set (first-boot wizard asks to change it)"
	else
		pass auth.default_password "changed"
	fi
fi

if id -nG "$U" 2>/dev/null | tr ' ' '\n' | grep -qx kali-trusted; then
	fail auth.kali_trusted "$U is in kali-trusted (passwordless root)"
else
	pass auth.kali_trusted "not a member"
fi
if [ -e /etc/sudoers.d/kali-grant-root ]; then
	fail auth.kali_grant_root "/etc/sudoers.d/kali-grant-root active"
else
	pass auth.kali_grant_root "diverted"
fi
leftover=()
for r in /usr/share/polkit-1/rules.d/sudo_on_live.rules /etc/polkit-1/rules.d/sudo_on_live.rules \
	/usr/share/polkit-1/rules.d/org.kali.pkexec.rules; do
	[ -e "$r" ] && leftover+=("$r")
done
if [ "${#leftover[@]}" -eq 0 ]; then pass auth.polkit "no passwordless polkit rules"; else fail auth.polkit "present: ${leftover[*]}"; fi

if grep -Eqs '^[^#]*pam_pwquality\.so' /etc/pam.d/common-password; then
	pass auth.pwquality_pam "pam_pwquality enabled"
else
	fail auth.pwquality_pam "pam_pwquality not in common-password"
fi
if grep -Eqs '^[[:space:]]*minlen[[:space:]]*=[[:space:]]*1[2-9]' /etc/security/pwquality.conf.d/90-osint.conf; then
	pass auth.pwquality_minlen ">= 12"
else
	fail auth.pwquality_minlen "minlen < 12"
fi
if grep -Eqs '^UMASK[[:space:]]+027' /etc/login.defs && grep -qs 'umask 027' /etc/profile.d/osint-umask.sh; then
	pass auth.umask "027"
else
	fail auth.umask "umask 027 not configured"
fi
