#!/bin/bash
# Live user / sudo / polkit: no passwordless root, no root path with the public default
# password (H-1); password policy; umask.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
U=osint

if ! getent passwd "$U" >/dev/null; then
	fail auth.user "user $U missing"
else
	pass auth.user "$U exists (uid $(id -u "$U"))"
fi

# The only NOPASSWD rules allowed: exactly these lines, in files byte-identical to the shipped
# ones (sha256 manifest written at build time by hook 0950-osint-integrity).
EXPECT_NET='osint ALL=(root) NOPASSWD: OSINT_NET_SAFE'
EXPECT_AI='osint ALL=(osint-ai) NOPASSWD: OSINT_AI_LAUNCH'
EXPECT_TOOLS='osint ALL=(root) NOPASSWD: OSINT_TOOLS_VERIFY'
EXPECT_CLIP='osint ALL=(root) NOPASSWD: OSINT_CLIPBOARD_SAFE'
MANIFEST=/usr/lib/osint-os/selftest/sudoers.sha256
PENDING=/run/osint-os/initial-password-pending

# 0 if the user's hash still verifies the public default password "osint".
has_default_password() {
	local h
	h="$(getent shadow "$U" | cut -d: -f2)"
	[[ "$h" == \$* ]] || return 1
	OSINT_H="$h" perl -e 'exit(crypt("osint", $ENV{OSINT_H}) eq $ENV{OSINT_H} ? 0 : 1)'
}
groups=" $(id -nG "$U" 2>/dev/null) "
in_sudo_group() { [[ "$groups" == *" sudo "* ]]; }
# What sudo itself says. $U always has the rule for osint-net: without it the answer is not one.
rules="$(sudo -l -U "$U" 2>/dev/null)" || true
[[ "$rules" == *osint-net* || "$rules" == *OSINT_NET* ]] || rules=""
# 0 if osint has any general (ALL commands) sudo rule or is in group sudo.
has_root_rule() {
	[ -e /etc/sudoers.d/live ] && return 0
	in_sudo_group && return 0
	[ -n "$rules" ] || return 0      # unknown: assume the worst
	grep -Eq '^[[:space:]]*\((ALL|root)( : ALL)?\) (NOPASSWD: )?ALL$' <<<"$rules"
}

if needs_root auth.sudo_nopasswd; then
	bad=()
	for f in /etc/sudoers /etc/sudoers.d/*; do
		[ -f "$f" ] || continue
		b="$(basename "$f")"
		case "$b" in *.*|*~) [ "$f" = /etc/sudoers ] || continue ;; esac
		while IFS= read -r l; do
			case "$l" in \#*|"") continue ;; esac
			if [ "$f" = /etc/sudoers.d/osint-net ] && [ "$l" = "$EXPECT_NET" ]; then continue; fi
			if [ "$f" = /etc/sudoers.d/osint-ai ] && [ "$l" = "$EXPECT_AI" ]; then continue; fi
			if [ "$f" = /etc/sudoers.d/osint-tools ] && [ "$l" = "$EXPECT_TOOLS" ]; then continue; fi
			if [ "$f" = /etc/sudoers.d/osint-clipboard ] && [ "$l" = "$EXPECT_CLIP" ]; then continue; fi
			bad+=("${f}: ${l}")
		done < <(grep -h 'NOPASSWD' "$f" 2>/dev/null | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
	done
	if [ ! -r "$MANIFEST" ]; then
		bad+=("${MANIFEST} missing")
	elif ! (cd / && sha256sum --quiet --strict -c "$MANIFEST" >/dev/null 2>&1); then
		bad+=("sudoers.d/osint-net, osint-ai, osint-tools or osint-clipboard differs from the shipped file")
	fi
	if [ "${#bad[@]}" -eq 0 ]; then
		pass auth.sudo_nopasswd "only the shipped osint-net (status/strict/deny), osint-ai (launch), osint-tools (install-tool --verify) and osint-clipboard (off) rules"
	else
		fail auth.sudo_nopasswd "${bad[*]}"
	fi
	if [ -z "$rules" ]; then
		fail auth.sudo_effective "sudo does not list the rights of $U"
	elif grep -Eq 'NOPASSWD: *ALL' <<<"$rules"; then
		fail auth.sudo_effective "$U has NOPASSWD: ALL"
	else
		pass auth.sudo_effective "$U needs a password for sudo"
	fi
	if [ -e /etc/sudoers.d/live ]; then
		if grep -qx "$U ALL=(ALL:ALL) ALL" /etc/sudoers.d/live && grep -qx 'Defaults use_pty' /etc/sudoers.d/live \
			&& ! grep -q 'NOPASSWD' /etc/sudoers.d/live; then
			pass auth.sudoers_live "password-protected sudo + use_pty (user-chosen password)"
		else
			fail auth.sudoers_live "/etc/sudoers.d/live is not the file written by set-initial-password"
		fi
	elif [ -e "$PENDING" ]; then
		pass auth.sudoers_live "absent: no general sudo rule until the initial password is set"
	else
		pass auth.sudoers_live "absent: no general sudo rule"
	fi
	# osint-tools (review I-1): verify without password, install/remove/update only for group
	# sudo with a password (exact argv); missing = osint tools/update cannot work.
	T=/etc/sudoers.d/osint-tools
	if [ ! -e "$T" ]; then
		fail auth.sudoers_tools "$T missing (osint tools install|verify / osint update cannot reach their helpers)"
	elif grep -qx 'Cmnd_Alias OSINT_TOOLS_VERIFY = /usr/lib/osint-os/install-tool --verify' "$T" \
		&& grep -qx '%sudo ALL=(root) PASSWD: OSINT_TOOLS_ADMIN' "$T"; then
		pass auth.sudoers_tools "install-tool --verify without password; install/remove/osint-update need the password"
	else
		fail auth.sudoers_tools "$T is not the shipped rule set"
	fi
	for f in /etc/sudoers.d/osint-net /etc/sudoers.d/osint-ai /etc/sudoers.d/osint-tools /etc/sudoers.d/osint-clipboard /etc/sudoers.d/live; do
		[ -e "$f" ] || continue
		m="$(stat -c '%a %U %G' "$f")"
		if [ "$m" = "440 root root" ]; then pass "auth.perms.$(basename "$f")" "$m"; else fail "auth.perms.$(basename "$f")" "$m"; fi
	done
	if visudo -cq >/dev/null 2>&1; then pass auth.sudoers_syntax "visudo -c ok"; else fail auth.sudoers_syntax "visudo -c failed"; fi

	# H-1: the public default password must never lead to root.
	if ! getent shadow "$U" >/dev/null; then
		warn auth.default_password "no shadow entry for $U"
	elif has_default_password; then
		if has_root_rule; then
			fail auth.default_password "public default password 'osint' still set AND $U has a sudo rule / group sudo"
		else
			pass auth.default_password "public default login password, but no sudo/root path"
		fi
	else
		pass auth.default_password "changed"
	fi
	if [ -e "$PENDING" ]; then
		if in_sudo_group; then
			fail auth.sudo_group "$U is in group sudo although the initial password is pending"
		else
			pass auth.sudo_group "$U not in group sudo (initial password pending)"
		fi
		warn auth.initial_password "not set yet: sudo is disabled until the user sets a password (menu: Set OSINT OS password)"
	else
		pass auth.initial_password "set (or not required)"
	fi
fi

# One-shot initial-password helper: polkit action limited to the active session + exact helper path.
P=/usr/share/polkit-1/actions/org.osintos.set-initial-password.policy
H=/usr/lib/osint-os/set-initial-password
if [ -f "$P" ] && grep -q '<allow_any>no</allow_any>' "$P" && grep -q '<allow_inactive>no</allow_inactive>' "$P" \
	&& grep -q "<annotate key=\"org.freedesktop.policykit.exec.path\">${H}</annotate>" "$P" \
	&& [ "$(stat -c '%a %U %G' "$H" 2>/dev/null)" = "755 root root" ]; then
	pass auth.polkit_initial_password "pkexec ${H} (active session only, one-shot)"
else
	fail auth.polkit_initial_password "polkit action or helper missing / modified"
fi

if [ -z "${groups// /}" ]; then
	fail auth.kali_trusted "the groups of $U cannot be read"
elif [[ "$groups" == *" kali-trusted "* ]]; then
	fail auth.kali_trusted "$U is in kali-trusted (passwordless root)"
else
	pass auth.kali_trusted "not a member"
fi
if [ -e /etc/sudoers.d/kali-grant-root ]; then
	fail auth.kali_grant_root "/etc/sudoers.d/kali-grant-root active"
else
	pass auth.kali_grant_root "not there"
fi
leftover=()
for r in /usr/share/polkit-1/rules.d/sudo_on_live.rules /etc/polkit-1/rules.d/sudo_on_live.rules \
	/usr/share/polkit-1/rules.d/org.kali.pkexec.rules; do
	[ -e "$r" ] && leftover+=("$r")
done
if [ "${#leftover[@]}" -eq 0 ]; then pass auth.polkit "no passwordless polkit rules"; else fail auth.polkit "present: ${leftover[*]}"; fi

# The AI agent user shares the investigator's logind session (sudo -u): polkit must deny it
# everything, or it inherits allow_active rights (NetworkManager, udisks2, reboot).
R=/etc/polkit-1/rules.d/10-osint-ai.rules
rdir="$(stat -c '%a %U %G' /etc/polkit-1/rules.d 2>/dev/null)"   # polkitd must be able to read it
if [ "$(id -u)" -ne 0 ] && [ ! -x /etc/polkit-1/rules.d ]; then
	# 0750 root:polkitd is the hardened mode: an ordinary user cannot look inside.
	skip auth.polkit_ai_denied "needs root (checked after every boot; now: sudo osint doctor); rules.d is ${rdir:-?}"
elif [ -f "$R" ] && [ "$(stat -c '%a %U %G' "$R" 2>/dev/null)" = "644 root root" ] \
	&& { [ "$rdir" = "750 root polkitd" ] || [ "$rdir" = "755 root root" ]; } \
	&& grep -Eq '^[[:space:]]*if \(subject\.user == "osint-ai"\) \{$' "$R" \
	&& grep -Eq '^[[:space:]]*return polkit\.Result\.NO;$' "$R" \
	&& ! grep -Eq 'Result\.(YES|AUTH_)' "$R"; then
	pass auth.polkit_ai_denied "$R denies every action to osint-ai"
else
	fail auth.polkit_ai_denied "$R missing, wrong mode or changed, or rules.d unreadable for polkitd (${rdir:-?}): osint-ai would inherit allow_active rights"
fi
# Rules files are evaluated by base name across /etc and /usr/share; an earlier file could
# answer for osint-ai before ours.
if [ "$(id -u)" -ne 0 ] && [ ! -x /etc/polkit-1/rules.d ]; then
	first=10-osint-ai.rules; order_note=" (skipped: needs root)"
else
	order_note=""
	first="$(find /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d -maxdepth 1 -name '*.rules' -printf '%f\n' 2>/dev/null | LC_ALL=C sort | head -n1)"
fi
if [ -n "$order_note" ]; then
	skip auth.polkit_ai_order "not checked$order_note"
elif [ "$first" = 10-osint-ai.rules ]; then
	pass auth.polkit_ai_order "10-osint-ai.rules is evaluated first"
else
	warn auth.polkit_ai_order "${first:-?} is evaluated before 10-osint-ai.rules"
fi

# A console that logs in by itself is a way round the screen lock (Ctrl+Alt+F1).
getty="$(systemctl cat 'getty@tty1.service' 2>/dev/null)" || true
if [[ "$getty" != *ExecStart=* ]]; then
	fail auth.tty_autologin "the settings of the text consoles cannot be read"
elif grep -Eq '^ExecStart=.*(--autologin|[[:space:]]-a[[:space:]])' <<<"$getty"; then
	fail auth.tty_autologin "text consoles log in without a password (boot parameter live-config.nottyautologin missing)"
else
	pass auth.tty_autologin "text consoles ask for a password"
fi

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
