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
# A new ESR with security fixes comes every four weeks. Kali can be late, and an old image does not update itself.
built="$(sed -n 's/^BuildID=\([0-9]\{8\}\).*/\1/p' /usr/lib/firefox-esr/application.ini 2>/dev/null | head -n1)"
if [ -n "$built" ] && secs="$(date -u -d "$built" +%s 2>/dev/null)"; then
	days=$((($(date +%s) - secs) / 86400))
	if [ "$days" -gt 42 ]; then
		warn firefox.age "the browser is ${days} days old and probably misses security fixes: run 'osint update', or use a newer OSINT OS"
	else
		pass firefox.age "built ${days} days ago"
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
