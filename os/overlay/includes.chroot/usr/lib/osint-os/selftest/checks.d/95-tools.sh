#!/bin/bash
# Every external program a module needs starts inside the engine's own sandbox (0.3.0 shipped
# theHarvester in a sandbox where it could never start). Offline: no program gets the network.
# timeout: 1200
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

needs_root tools.sandbox || exit 0
PY=/opt/osint-os/venv/bin/python
if [ ! -x "$PY" ] || ! getent passwd osint >/dev/null; then
	skip tools.sandbox "OSINT OS application or user osint missing"
	exit 0
fi
# as the investigator, like the engine; the script is read by root and passed on stdin
if ! timeout 1150 runuser -u osint -- env -i HOME="$(getent passwd osint | cut -d: -f6)" PATH=/usr/bin:/bin LANG=C.UTF-8 \
	"$PY" -I - <"$(dirname "${BASH_SOURCE[0]}")/../tools_sandbox.py"; then
	fail tools.sandbox "the check itself failed"
fi
