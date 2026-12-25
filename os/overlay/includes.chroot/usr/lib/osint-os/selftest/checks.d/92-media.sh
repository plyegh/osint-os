#!/bin/bash
# What a picture or a video tells (0.8.0), with the osint command on real files, and the network mode that
# Studio shows before its self-test is done. Offline.
# timeout: 1300
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY=/opt/osint-os/venv/bin/python
if ! is_root && [ "$(id -un)" != osint ]; then
	needs_root osint.media
	exit 0
fi
if [ ! -x "$PY" ] || ! home="$(getent passwd osint | cut -d: -f6)" || [ -z "$home" ]; then
	skip osint.media "OSINT OS application or user osint missing"
	exit 0
fi
as_osint() { # <seconds> <command>...: as the investigator, with a clean environment
	local as=() t="$1"
	shift
	! is_root || as=(runuser -u osint --)
	timeout "$t" "${as[@]}" env -i HOME="$home" PATH=/usr/bin:/bin LANG=C.UTF-8 "$@"
}

# The mode comes from the file of osint-net alone: Studio does not wait for the self-test.
as=()
! is_root || ! grep -qsx 'osint-studio (enforce)' /sys/kernel/security/apparmor/profiles || as=(/usr/bin/aa-exec -p osint-studio --)
out="$(as_osint 60 "${as[@]}" "$PY" -I -c '
import time
from osint_os.studio import system
start = time.monotonic()
mode = system.net_mode()
print(mode["mode"], mode["available"], int(time.monotonic() - start))' 2>&1 | tail -n1)"
mode="$(head -c 16 /run/osint-os/net-mode 2>/dev/null | tr -cd 'a-z-')"
case "$out" in
	"$mode True "[0-4]) pass osint.net_mode_studio "Studio reads \"$mode\" at once, without the self-test" ;;
	*) fail osint.net_mode_studio "osint-net says \"$mode\", Studio says: ${out:0:150}" ;;
esac

# A full run writes a case and takes a minute on a slow machine: with the root report only.
needs_root osint.media || exit 0
if ! as_osint 1200 "$PY" -I - /usr/local/bin/osint "$DIR/samples" <"$DIR/media_probe.py"; then
	fail osint.media "the check itself failed"
fi
