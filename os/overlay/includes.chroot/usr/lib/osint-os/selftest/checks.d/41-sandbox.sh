#!/bin/bash
# Sandbox of the network mode units (HARDENING #69), and that the self-test itself sees the real system.
# timeout: 120
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

D=/etc/systemd/system

# ---- the settings in force (drop-ins included) ---------------------------------------------------------------------
want=(NoNewPrivileges=yes ProtectSystem=strict ReadOnlyPaths=/run ProtectHome=yes PrivateDevices=yes PrivateTmpEx=disconnected ProtectKernelTunables=yes
	ProtectKernelModules=yes ProtectKernelLogs=yes ProtectControlGroups=yes ProtectClock=yes ProtectHostname=yes
	ProtectProc=invisible RestrictNamespaces=yes RestrictRealtime=yes RestrictSUIDSGID=yes LockPersonality=yes
	MemoryDenyWriteExecute=yes SystemCallArchitectures=native CapabilityBoundingSet= AmbientCapabilities=)
for u in osint-net-boot osint-net-resume; do
	now="$(systemctl show -a "$u.service" 2>/dev/null)"      # -a: also empty ones
	bad=()
	for w in "${want[@]}"; do grep -qxF -- "$w" <<<"$now" || bad+=("not $w"); done
	grep -q '^SystemCallFilter=.' <<<"$now" || bad+=("no SystemCallFilter")
	case "$u" in
		*-boot) grep -qx 'PrivateNetwork=yes' <<<"$now" || bad+=("has a network") ;;
		*) grep -qxE 'RestrictAddressFamilies=(AF_UNIX AF_NETLINK|AF_NETLINK AF_UNIX)' <<<"$now" || bad+=("socket types not limited") ;;
	esac
	grep -qx 'Result=success' <<<"$now" || bad+=("ended with $(sed -n 's/^Result=//p' <<<"$now")")
	if [ "${#bad[@]}" -eq 0 ]; then
		pass "service.sandbox.$u" "no capability, read-only system, no home, few system calls; the unit worked"
	else
		fail "service.sandbox.$u" "$(IFS=';'; echo "${bad[*]}")"
	fi
done

# ---- what the kernel makes of them: the unit's own lines around a probe ------------------------------------------------
needs_root service.sandbox.probe || exit 0
probe='import os, socket
out = []
def test(name, f):
    try:
        f()
        out.append(name)
    except OSError:
        pass
def new(p):
    os.close(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    os.unlink(p)
for d in ("/run/osint-os", "/var/lib/osint-os", "/etc", "/usr", "/run", "/proc/sys/kernel"):
    test("write:" + d, lambda: new(d + "/.osint-probe"))
test("home", lambda: os.listdir("/home"))
test("inet", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).close())
test("unix", lambda: socket.socket(socket.AF_UNIX).close())
test("netlink", lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0).close())
test("namespace", lambda: os.unshare(os.CLONE_NEWNS))
test("cmdline", lambda: open("/proc/cmdline").close())
for line in open("/proc/self/status"):
    if line.startswith(("CapEff", "CapBnd")) and int(line.split()[1], 16):
        out.append("capabilities")
    if line.startswith("NoNewPrivs") and line.split()[1] != "1":
        out.append("new-privileges")
print(*out)'
free="$(cd / && /usr/bin/python3 -I -c "$probe" 2>&1 | tail -n1)"
# A copy of each unit with the probe as its program, so that systemd reads the lines as it reads the unit.
R=/run/systemd/system
P="$(mktemp -d /run/osint-probe-sandbox.XXXXXX)"
trap 'rm -rf -- "$P" "$R"/osint-probe-osint-net-*.service; systemctl daemon-reload' EXIT
printf '%s\n' "$probe" >"$P/probe.py"
chmod 0755 "$P"
chmod 0644 "$P/probe.py"
mkdir -p "$R"
for u in osint-net-boot osint-net-resume; do
	{ printf '[Unit]\nDescription=OSINT OS self-test: sandbox of %s\n' "$u"
	sed -n '/^\[Service\]/,/^\[Install\]/p' "$D/$u.service" 2>/dev/null | grep -vE '^(ExecStart|RemainAfterExit|TimeoutStartSec|\[Install\]|#)'
	printf 'ExecStart=/usr/bin/python3 -I %s\nTimeoutStartSec=40\nStandardOutput=file:%s\nStandardError=file:%s\n' "$P/probe.py" "$P/$u" "$P/$u"
	} >"$R/osint-probe-$u.service"
done
systemctl daemon-reload
for u in osint-net-boot osint-net-resume; do
	expect="write:/run/osint-os cmdline"
	[ "$u" = osint-net-boot ] || expect="write:/run/osint-os unix netlink cmdline"
	if [[ "$free" != *write:/etc* || "$free" != *inet* || "$free" != *namespace* || "$free" != *capabilities* || "$free" != *new-privileges* ]]; then
		fail "service.sandbox.probe.$u" "the probe does not work: ${free:0:200}"
		continue
	fi
	systemctl start "osint-probe-$u.service" 2>/dev/null
	out="$(tail -n1 "$P/$u" 2>/dev/null)"
	if [ "$out" = "$expect" ]; then
		pass "service.sandbox.probe.$u" "possible in there: ${out}"
	else
		fail "service.sandbox.probe.$u" "possible in there: ${out:0:200} (expected: $expect)"
	fi
done

# ---- this self-test: same files, network and rights as the system it judges --------------------------------------------
# Its units deny a few system calls. More than that would turn "refused by the unit" into a PASS.
bad=()
for n in mnt net pid user ipc uts cgroup; do
	a="$(readlink "/proc/self/ns/$n")" b="$(readlink "/proc/1/ns/$n")"
	[ -n "$a" ] && [ "$a" = "$b" ] || bad+=("another $n namespace")
done
[ "$(grep '^CapBnd' /proc/self/status)" = "$(grep '^CapBnd' /proc/1/status)" ] || bad+=("fewer capabilities than the system")
grep -qx 'NoNewPrivs:[[:space:]]*0' /proc/self/status || bad+=("NoNewPrivileges is set")
for u in osint-selftest-report osint-selftest; do
	now="$(systemctl show "$u.service" 2>/dev/null)"
	grep -qx 'NoNewPrivileges=no' <<<"$now" || bad+=("$u: NoNewPrivileges")
	grep -q '^SystemCallFilter=.' <<<"$now" || bad+=("$u: no SystemCallFilter")
done
if [ "${#bad[@]}" -eq 0 ]; then
	pass selftest.unit_view "the self-test sees the system as it is; it cannot load modules, reboot or set the clock"
else
	fail selftest.unit_view "$(IFS=';'; echo "${bad[*]}")"
fi
