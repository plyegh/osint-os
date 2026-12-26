#!/bin/bash
# Every external program a module needs starts inside the engine's own sandbox (0.3.0 shipped
# theHarvester in a sandbox where it could never start). Offline: no program gets the network.
# Three runs: tools.sandbox.* as the command line starts them, tools.studio.* under Studio's profile, tools.gateway.* in the
# surroundings of the AI gateway (its AppArmor profile and the settings of its unit), where a stricter
# setting broke bubblewrap before.
# timeout: 3000
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

needs_root tools.sandbox || exit 0
PY=/opt/osint-os/venv/bin/python
SCRIPT="$(dirname "${BASH_SOURCE[0]}")/../tools_sandbox.py"
UNIT=/usr/lib/systemd/user/osint-gatewayd.service
if [ ! -x "$PY" ] || ! getent passwd osint >/dev/null; then
	skip tools.sandbox "OSINT OS application or user osint missing"
	exit 0
fi
home="$(getent passwd osint | cut -d: -f6)"
# as the investigator, like the engine; the script is read by root and passed on stdin
if ! timeout 1150 runuser -u osint -- env -i HOME="$home" PATH=/usr/bin:/bin LANG=C.UTF-8 \
	"$PY" -I - sandbox <"$SCRIPT"; then
	fail tools.sandbox "the check itself failed"
fi
# Studio: its profile, with osint-tool stacked on it for the programs (needs bubblewrap's no_new_privs to be tested)
if ! grep -qsx 'osint-studio (enforce)' /sys/kernel/security/apparmor/profiles; then
	fail tools.studio "nothing checked: the profile osint-studio is not in force"
elif ! timeout 600 runuser -u osint -- \
	env -i HOME="$home" PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/aa-exec -p osint-studio -- "$PY" -I - studio exiftool ffmpeg yt-dlp osint-codes osint-c2pa <"$SCRIPT"; then
	fail tools.studio "the check itself failed"
fi

# The unit's own lines, so that a setting added there later is tested too.
props=()
while IFS= read -r l; do
	# without "-": the check must not run unconfined when the profile is missing
	[[ "$l" != AppArmorProfile=-* ]] || l="AppArmorProfile=${l#AppArmorProfile=-}"
	props+=(-p "$l")
done < <(grep -E '^(AppArmorProfile|NoNewPrivileges|LockPersonality|MemoryDeny[A-Za-z]*|Restrict[A-Za-z]*|Protect[A-Za-z]*|Private[A-Za-z]*|SystemCall[A-Za-z]*|CapabilityBoundingSet|AmbientCapabilities|UMask|Limit[A-Z]*)=' "$UNIT")
if [ "${#props[@]}" -lt 4 ]; then
	fail tools.gateway "no settings found in $UNIT"
elif ! timeout 1200 systemd-run --quiet --wait --pipe --collect -p User=osint -p RuntimeMaxSec=1150 "${props[@]}" \
	/usr/bin/env -i HOME="$home" PATH=/usr/bin:/bin LANG=C.UTF-8 "$PY" -I - gateway <"$SCRIPT"; then
	fail tools.gateway "the check itself failed"
fi

# osint-parser is an allow-list too, and by now it ran everywhere (92-media.sh, 73-watch.sh and here): a denial is a gap
# in it or an attack.
journalctl --sync 2>/dev/null || true
klog="$(kernel_log)" || klog=""
den="$(grep 'apparmor="DENIED"' <<<"$klog" | grep 'profile="osint-parser"' | sort -u)"
if [ -z "$klog" ]; then
	fail apparmor.parser_denials "the kernel log cannot be read: denials would not be noticed"
elif [ -z "$den" ]; then
	pass apparmor.parser_denials "no AppArmor denials for the programs that read codes and signatures"
else
	fail apparmor.parser_denials "$(wc -l <<<"$den") denial(s), first: $(head -n1 <<<"$den" | grep -oE '(operation|profile|name|requested_mask)="[^"]*"' | tr '\n' ' ')"
fi
