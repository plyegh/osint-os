#!/bin/bash
# OSINT OS (role 9): record the size of an ISO, and fail when it grew past the limit of the release.
#
#   installer/ci/iso-size.sh <iso> [<record>]
#
# <record> (default: <iso without .iso>.size.txt) gets "bytes=", "mb=" (1 MB = 1,000,000 bytes) and "limit_mb=", also
# when the ISO is too large. 0.7.0 had 1,545 MB (docs/releases/0.8.0.md). Raise MAX_ISO_MB only with a reason in the
# release notes: people download the ISO over slow lines.
set -euo pipefail
readonly MAX_ISO_MB=1560

iso="${1:?usage: iso-size.sh <iso> [<record>]}"
record="${2:-${iso%.iso}.size.txt}"
bytes="$(stat -c %s -- "$iso")"
mb="$(( bytes / 1000000 )).$(( bytes % 1000000 / 100000 ))"
printf 'bytes=%s\nmb=%s\nlimit_mb=%s\n' "$bytes" "$mb" "$MAX_ISO_MB" | tee "$record"
if [ "$bytes" -gt $(( MAX_ISO_MB * 1000000 )) ]; then
	echo "iso-size: $mb MB is more than $MAX_ISO_MB MB" >&2
	exit 1
fi
