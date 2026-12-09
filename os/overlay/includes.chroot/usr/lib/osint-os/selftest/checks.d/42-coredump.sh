#!/bin/bash
# Core dumps disabled everywhere.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

if [ "$(ulimit -H -c)" = "0" ]; then pass coredump.rlimit "hard core limit 0"; else fail coredump.rlimit "hard core limit is $(ulimit -H -c)"; fi
if grep -Eq '^\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0' /etc/security/limits.d/90-osint-nocore.conf 2>/dev/null; then
	pass coredump.limits_conf "* hard core 0"
else
	fail coredump.limits_conf "limits.d rule missing"
fi
if grep -qx 'Storage=none' /etc/systemd/coredump.conf.d/90-osint.conf 2>/dev/null; then
	pass coredump.systemd "Storage=none"
else
	fail coredump.systemd "coredump.conf.d drop-in missing"
fi
if [ "$(cat /proc/sys/kernel/core_pattern 2>/dev/null)" = "|/bin/false" ]; then
	pass coredump.core_pattern "|/bin/false"
else
	fail coredump.core_pattern "core_pattern is '$(cat /proc/sys/kernel/core_pattern 2>/dev/null)'"
fi
case "$(unit_enabled_state systemd-coredump.socket)" in
	masked|not-found) pass coredump.socket "systemd-coredump.socket masked/absent" ;;
	*) fail coredump.socket "systemd-coredump.socket not masked" ;;
esac
