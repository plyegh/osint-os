#!/bin/bash
# Daily check of watched entities (HARDENING #57): off unless the investigator turned it on, and its
# sandbox in force without breaking the sandbox of the external programs.
# timeout: 1300
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

S=osint-watch.service
T=osint-watch.timer
D=/usr/lib/systemd/user
H=/usr/lib/osint-os/watch-timer
U=osint
SCRIPT="$(dirname "${BASH_SOURCE[0]}")/../tools_sandbox.py"
uid="$(id -u "$U" 2>/dev/null)"
home="$(getent passwd "$U" | cut -d: -f6)"
# um <command>...: with the service manager of the investigator's session
um() {
	local as=()
	! is_root || as=(runuser -u "$U" --)
	(cd / && timeout 1200 "${as[@]}" env -i HOME="$home" PATH=/usr/bin:/bin LC_ALL=C XDG_RUNTIME_DIR="/run/user/${uid}" "$@")
}
session=0
if [ -n "$uid" ] && { is_root || [ "$(id -u)" = "$uid" ]; } && um systemctl --user show -p Version >/dev/null 2>&1; then session=1; fi

bad=()
for f in "$D/$S" "$D/$T"; do
	[ "$(stat -c '%a %U %G' "$f" 2>/dev/null)" = "644 root root" ] || bad+=("$f missing or not 0644 root")
	grep -qx "ConditionUser=$U" "$f" 2>/dev/null || bad+=("$f without ConditionUser=$U")
done
[ "$(stat -c '%a %U %G' "$H" 2>/dev/null)" = "755 root root" ] || bad+=("$H missing or not 0755 root")
[ "$(grep -c '^Exec' "$D/$S" 2>/dev/null)" = 1 ] \
	&& grep -qx 'ExecStart=/usr/local/bin/osint watch run --due --all-cases' "$D/$S" || bad+=("$S runs something else")
grep -qx 'SuccessExitStatus=4 SIGTERM' "$D/$S" 2>/dev/null || bad+=("$S: exit status 4 (a case could not be checked) counts as a crash")
grep -qxE 'RandomizedDelaySec=[1-9][0-9]*h' "$D/$T" 2>/dev/null || bad+=("$T without a random delay")
help="$(cd / && timeout 20 /usr/local/bin/osint watch --help 2>/dev/null)"
[[ "$help" == *--due* && "$help" == *--all-cases* ]] || bad+=("the osint command does not know: watch run --due --all-cases")
if [ "${#bad[@]}" -eq 0 ]; then pass osint.watch_units "$T, $S, $H"; else fail osint.watch_units "$(IFS=';'; echo "${bad[*]}")"; fi

# Off by default for every account; on is the investigator's own choice and not a fault.
st="$(systemctl --global is-enabled "$T" 2>/dev/null)" || true
if [ "$st" != disabled ]; then
	fail osint.watch_timer "$T is ${st:-missing} for every user (expected: disabled, each user decides)"
elif [ "$session" -eq 0 ]; then
	pass osint.watch_timer "not enabled by the system"
	skip osint.watch_state "no session of $U"
else
	pass osint.watch_timer "not enabled by the system"
	case "$(um "$H" status 2>/dev/null)" in
		on) info osint.watch_state "automatic check is on (turned on by $U; off: osint watch auto off)" ;;
		off) info osint.watch_state "automatic check is off (default)" ;;
		*) fail osint.watch_state "$H does not work in the session of $U" ;;
	esac
	# The unit writes nothing to the journal, so the result of the last check is told here (unset: none yet).
	last="$(um systemctl --user show "$S" -p ExecMainExitTimestampMonotonic -p ExecMainStatus -p Result 2>/dev/null)"
	if ! grep -qx 'ExecMainExitTimestampMonotonic=0' <<<"$last"; then
		case "$(sed -n 's/^ExecMainStatus=//p' <<<"$last") $(sed -n 's/^Result=//p' <<<"$last")" in
			"0 success"|"15 success") pass osint.watch_last "the last automatic check ended normally" ;;
			"4 success") warn osint.watch_last "the last automatic check could not check every case; to see which: osint watch run --due --all-cases" ;;
			*) warn osint.watch_last "the last automatic check failed ($(tr '\n' ' ' <<<"$last"))" ;;
		esac
	fi
fi

# Studio reaches the timer only through the helper (its profile closes the service manager).
if [ "$session" -eq 1 ] && is_root && grep -qsx 'osint-studio (enforce)' /sys/kernel/security/apparmor/profiles; then
	# through a shell: what aa-exec itself starts stays in the profile, only the next exec follows its rules (PUx)
	# shellcheck disable=SC2016 # $1 expands in the probed shell
	out="$(um /usr/bin/aa-exec -p osint-studio -- /bin/sh -c '"$1" status; exit' sh "$H" 2>&1 | tail -n1)"
	case "$out" in
		on|off) pass apparmor.probe.osint-studio.watch "Studio can read and set the automatic check" ;;
		*) fail apparmor.probe.osint-studio.watch "from Studio's profile $H says: ${out:0:150}" ;;
	esac
	# The environment of what the session bus starts (LD_PRELOAD) is closed too. The request sets nothing.
	out="$(um /usr/bin/aa-exec -p osint-studio -- /usr/bin/gdbus call --session --timeout 10 --dest org.freedesktop.DBus \
		--object-path /org/freedesktop/DBus --method org.freedesktop.DBus.UpdateActivationEnvironment '@a{ss} {}' 2>&1 | tr '\n' ' ')"
	case "$out" in
		*AccessDenied*) pass apparmor.probe.osint-studio.busenv "environment of D-Bus services closed" ;;
		*) fail apparmor.probe.osint-studio.busenv "environment of D-Bus services: ${out:0:150}" ;;
	esac
fi

# "n changes" reaches the desktop from the daily check, and the AI gateway cannot speak as OSINT OS. Asks for
# the name of the notification service, which shows nothing.
notifier() { # [aa-exec -p <profile> --]
	um "$@" /usr/bin/dbus-send --session --print-reply --reply-timeout=15000 --dest=org.freedesktop.Notifications \
		/org/freedesktop/Notifications org.freedesktop.Notifications.GetServerInformation 2>&1 | tr -s '\n ' ' '
}
if [ "$session" -eq 1 ] && is_root && grep -qsx 'osint-watch (enforce)' /sys/kernel/security/apparmor/profiles; then
	if [[ "$(notifier)" != *"method return"* ]]; then
		skip apparmor.probe.osint-watch.notify "no notification service in this session"
		skip apparmor.probe.osint-gatewayd.notify "no notification service in this session"
	else
		out="$(notifier /usr/bin/aa-exec -p osint-watch --)"
		case "$out" in
			*"method return"*) pass apparmor.probe.osint-watch.notify "the daily check can show its notification" ;;
			*) fail apparmor.probe.osint-watch.notify "no notification from the daily check: ${out:0:200}" ;;
		esac
		out="$(notifier /usr/bin/aa-exec -p osint-gatewayd --)"
		case "$out" in
			*AccessDenied*) pass apparmor.probe.osint-gatewayd.notify "the AI gateway cannot show notifications" ;;
			*) fail apparmor.probe.osint-gatewayd.notify "the AI gateway can show notifications: ${out:0:200}" ;;
		esac
	fi
fi

# Settings in force: from the service manager (drop-ins and copies in the home directory included),
# without a session from the file.
want=(NoNewPrivileges=yes LockPersonality=yes RestrictRealtime=yes ProtectClock=yes ProtectControlGroups=yes
	ProtectSystem=strict PrivateTmp=yes PrivateDevices=yes PrivateIPC=yes UMask=0077
	StandardOutput=null StandardError=null)
bad=()
from="file"
if [ "$session" -eq 1 ]; then
	from="in force"
	now="$(um systemctl --user show "$S" 2>/dev/null)"
	grep -qE '^AppArmorProfile=-?osint-watch$' <<<"$now" || bad+=("no AppArmor profile")
	grep -qx "TimeoutStartUSec=2h" <<<"$now" || bad+=("no time limit")
	grep -qE '^SystemCallFilter=.+' <<<"$now" || bad+=("no SystemCallFilter")
	grep -q "^TemporaryFileSystem=${home}:" <<<"$now" || bad+=("home directory visible")
	# as in watch-timer: /etc/systemd/user is the owner's, a unit file or drop-in anywhere else is not
	for u in "$S" "$T"; do
		f="$(um systemctl --user show -p FragmentPath --value "$u" 2>/dev/null)"
		[ "$f" = "$D/$u" ] || bad+=("$u replaced: $f")
		drop="$(um systemctl --user show -p DropInPaths --value "$u" 2>/dev/null)"
		for f in $drop; do
			case "$f" in "$D"/* | /etc/systemd/user/*) ;; *) bad+=("$u changed by $f") ;; esac
		done
		[ -z "$drop" ] || warn osint.watch_dropins "$u has drop-ins: $drop"
	done
else
	now="$(cat "$D/$S" 2>/dev/null)"
	want+=(AppArmorProfile=osint-watch TimeoutStartSec=2h "TemporaryFileSystem=%h:ro,mode=0700")
	grep -q '^SystemCallFilter=' <<<"$now" || bad+=("no SystemCallFilter")
fi
for w in "${want[@]}"; do
	grep -qxF -- "$w" <<<"$now" || bad+=("not ${w}")
done
if [ "${#bad[@]}" -eq 0 ]; then
	pass osint.watch_sandbox "${from}: read-only system, home hidden but for the cases, no messages in the journal"
else
	fail osint.watch_sandbox "${from}: $(IFS=';'; echo "${bad[*]}")"
fi

# The external programs still start in there (a verification boot tries all of them).
if [ "$session" -eq 0 ]; then
	skip tools.watch "no session of $U"
	exit 0
fi
only=(exiftool osint-codes osint-c2pa)
! selftest_boot || only=()
props=()
while IFS= read -r l; do
	l="${l//%h/$home}"
	l="${l//%t//run/user/$uid}"
	case "$l" in
		AppArmorProfile=-*) l="AppArmorProfile=${l#AppArmorProfile=-}" ;;   # never unconfined without notice
		BindPaths=*) [ -d "${l#BindPaths=}" ] || continue ;;                # no case yet
	esac
	props+=(-p "$l")
done < <(grep -E '^(AppArmorProfile|NoNewPrivileges|LockPersonality|MemoryDeny[A-Za-z]*|Restrict[A-Za-z]*|Protect[A-Za-z]*|Private[A-Za-z]*|SystemCall[A-Za-z]*|TemporaryFileSystem|BindPaths|BindReadOnlyPaths|InaccessiblePaths|UMask|Limit[A-Z]*)=' "$D/$S")
if [ "${#props[@]}" -lt 20 ]; then
	fail tools.watch "no settings found in $D/$S"
elif ! { err="$( { um systemd-run --user --quiet --wait --pipe --collect -p RuntimeMaxSec=1150 "${props[@]}" \
	/usr/bin/env -i HOME="$home" PATH=/usr/bin:/bin LANG=C.UTF-8 \
	/opt/osint-os/venv/bin/python -I - watch "${only[@]}" <"$SCRIPT" >&3; } 2>&1)"; } 3>&1; then
	fail tools.watch "the check itself failed: $(tail -c 300 <<<"$err" | tr '\n' ' ')"
fi

# osint-watch is an allow-list: a denial is a gap in it or an attack (see apparmor.osint_denials).
if is_root; then
	journalctl --sync 2>/dev/null || true
	klog="$(kernel_log)" || klog=""
	den="$(grep 'apparmor="DENIED"' <<<"$klog" | grep 'profile="osint-watch"' | sort -u)"
	if [ -z "$klog" ]; then
		fail apparmor.watch_denials "the kernel log cannot be read: denials would not be noticed"
	elif [ -z "$den" ]; then
		pass apparmor.watch_denials "no AppArmor denials for osint-watch, external programs included"
	else
		fail apparmor.watch_denials "$(wc -l <<<"$den") denial(s), first: $(head -n1 <<<"$den" | grep -oE '(operation|profile|name|requested_mask)="[^"]*"' | tr '\n' ' ')"
	fi
fi
