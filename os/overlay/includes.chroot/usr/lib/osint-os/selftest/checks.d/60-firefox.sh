#!/bin/bash
# Firefox ESR enterprise policy present and parseable.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

P=/etc/firefox-esr/policies/policies.json
if [ ! -r "$P" ]; then
	fail firefox.policy "$P missing"
	exit 0
fi
if python3 -I -c 'import json,sys; p=json.load(open(sys.argv[1]))["policies"]; sys.exit(0 if p.get("DisableTelemetry") is True and p.get("HttpsOnlyMode") else 1)' "$P" 2>/dev/null; then
	pass firefox.policy "$P valid (telemetry off, HTTPS-Only)"
else
	fail firefox.policy "$P invalid or missing key settings"
fi
D=/usr/lib/firefox-esr/distribution/policies.json
if [ "$(readlink -f "$D" 2>/dev/null)" = "$P" ]; then
	pass firefox.policy_distribution "$D -> $P"
else
	warn firefox.policy_distribution "$D is not our policy (the /etc one still takes precedence)"
fi
# Is the browser behind its ESR branch? No check here goes online, so this is what the dates and the package lists say:
# Mozilla builds an ESR about a week before its release and releases the next one four weeks later. So 35 days after
# the build there is most likely a newer one, whether Kali has it already or not.
built="$(sed -n 's/^BuildID=\([0-9]\{8\}\).*/\1/p' /usr/lib/firefox-esr/application.ini 2>/dev/null | head -n1)"
if [ -n "$built" ] && secs="$(date -u -d "$built" +%s 2>/dev/null)"; then
	days=$((($(date +%s) - secs) / 86400))
	pkg="$(LC_ALL=C apt-cache policy firefox-esr 2>/dev/null)"
	have="$(sed -n 's/^  Installed: //p' <<<"$pkg")"
	offer="$(sed -n 's/^  Candidate: //p' <<<"$pkg")"
	if [ -n "$offer" ] && dpkg --compare-versions "$offer" gt "$have" 2>/dev/null; then
		warn firefox.age "Kali has a newer browser (${offer}, installed ${have}): run 'osint update'"
	elif [ "$days" -ge 35 ]; then
		warn firefox.age "built ${days} days ago: Mozilla has probably released a newer version with security fixes. Run 'osint update'; if nothing comes, Kali does not have it yet"
	else
		pass firefox.age "built ${days} days ago; by the calendar the newest of its branch (not checked online)"
	fi
else
	warn firefox.age "age of the browser unknown"
fi
B=/usr/share/firefox-esr/distribution/distribution.ini
if [ ! -e "$B" ]; then
	pass firefox.bookmarks "no web links added by a package"
else
	warn firefox.bookmarks "$B is back: new profiles get the links of its package"
fi
