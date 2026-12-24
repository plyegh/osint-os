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
	out="$(um /usr/bin/aa-exec -p osint-studio -- "$H" status 2>&1 | tail -n1)"
	case "$out" in
		on|off) pass apparmor.probe.osint-studio.watch "Studio can read and set the automatic check" ;;
		*) fail apparmor.probe.osint-studio.watch "from Studio's profile $H says: ${out:0:150}" ;;
	esac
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
	grep -qE '^AppArmorProfile=-?osint-gatewayd$' <<<"$now" || bad+=("no AppArmor profile")
	grep -qx "TimeoutStartUSec=2h" <<<"$now" || bad+=("no time limit")
	grep -qE '^SystemCallFilter=.+' <<<"$now" || bad+=("no SystemCallFilter")
	grep -q "^TemporaryFileSystem=${home}:" <<<"$now" || bad+=("home directory visible")
	grep -qx "FragmentPath=$D/$S" <<<"$now" || bad+=("$S replaced: $(sed -n 's/^FragmentPath=//p' <<<"$now")")
	drop="$(sed -n 's/^DropInPaths=//p' <<<"$now")"
	[ -z "$drop" ] || warn osint.watch_dropins "$S has drop-ins: $drop"
else
	now="$(cat "$D/$S" 2>/dev/null)"
	want+=(AppArmorProfile=-osint-gatewayd TimeoutStartSec=2h "TemporaryFileSystem=%h:ro,mode=0700")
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
only=(exiftool)
! selftest_boot || only=()
props=()
while IFS= read -r l; do
	l="${l//%h/$home}"
	l="${l//%t//run/user/$uid}"
	case "$l" in
		AppArmorProfile=*) l="AppArmorProfile=${l#AppArmorProfile=-}" ;;   # never unconfined without notice
		BindPaths=*) [ -d "${l#BindPaths=}" ] || continue ;;                # no case yet
	esac
	props+=(-p "$l")
done < <(grep -E '^(AppArmorProfile|NoNewPrivileges|LockPersonality|MemoryDeny[A-Za-z]*|Restrict[A-Za-z]*|Protect[A-Za-z]*|Private[A-Za-z]*|SystemCall[A-Za-z]*|TemporaryFileSystem|BindPaths|BindReadOnlyPaths|InaccessiblePaths|UMask|Limit[A-Z]*)=' "$D/$S")
if [ "${#props[@]}" -lt 20 ]; then
	fail tools.watch "no settings found in $D/$S"
elif ! um systemd-run --user --quiet --wait --pipe --collect -p RuntimeMaxSec=1150 "${props[@]}" \
	/usr/bin/env -i HOME="$home" PATH=/usr/bin:/bin LANG=C.UTF-8 \
	/opt/osint-os/venv/bin/python -I - watch "${only[@]}" <"$SCRIPT"; then
	fail tools.watch "the check itself failed"
fi
