# shellcheck shell=bash
# Helpers for OSINT OS self-test checks (sourced by checks.d/*.sh; role 3, verified by role 13).
# Each check prints lines "PASS|FAIL|WARN|SKIP|INFO <id> <detail>"; ids are stable (HARDENING.md).
#   WARN  needs attention but is not a broken protection
#   SKIP  could not be checked here (needs root, no session yet)
#   INFO  a property of the machine that OSINT OS cannot change (e.g. a VM without an IOMMU)
# Only FAIL and WARN ask for attention.

pass() { printf 'PASS %s %s\n' "$1" "${2:-}"; }
fail() { printf 'FAIL %s %s\n' "$1" "${2:-}"; }
warn() { printf 'WARN %s %s\n' "$1" "${2:-}"; }
skip() { printf 'SKIP %s %s\n' "$1" "${2:-}"; }
info() { printf 'INFO %s %s\n' "$1" "${2:-}"; }

is_root() { [ "$(id -u)" -eq 0 ]; }

# selftest_boot: a verification boot (kernel command line osint.selftest=1). Checks that change the
# running system for a moment (Tor modes) only run there.
selftest_boot() { grep -qw 'osint\.selftest=1' /proc/cmdline; }

# needs_root <id>: prints SKIP and returns 1 when not root.
needs_root() {
	if is_root; then return 0; fi
	skip "$1" "needs root (checked after every boot; now: sudo /usr/local/bin/osint doctor)"
	return 1
}

# sysctl_value <key> -> value on stdout (tabs/spaces squeezed); returns 1 if the key is absent.
sysctl_value() {
	local path="/proc/sys/${1//.//}"
	[ -r "$path" ] || return 1
	tr -s ' \t' ' ' <"$path"
}

# What the last update left on purpose, "NAME: REASON" per line (installer/update/apply.sh). It is there on updated
# systems only. It turns a FAIL into an INFO, so it counts only when nobody but root could have written it and every
# line has the right form.
KEPT=/var/lib/osint-os/kept-packages
updated_system() {
	[ -f "$KEPT" ] && [ ! -L "$KEPT" ] && [ "$(stat -c '%u %g %a %h' "$KEPT" 2>/dev/null)" = "0 0 644 1" ] \
		&& [ -n "$(find "${KEPT%/*}" -maxdepth 0 -uid 0 ! -perm /022 2>/dev/null)" ] && [ "$(stat -c %s "$KEPT")" -le 65536 ] \
		&& ! LC_ALL=C grep -qavE '^[a-z0-9][a-z0-9.+-]{1,63}: [ -~]{1,200}$' "$KEPT"
}
# kept_reason <package or setting>: why the update left it; 1 if it did not
kept_reason() {
	updated_system && awk -v n="$1: " 'index($0, n) == 1 { print substr($0, length(n) + 1); f = 1; exit } END { exit !f }' "$KEPT"
}
installed() { [ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null)" = installed ]; }

# kernel_log -> the kernel messages of this boot; 1 if there are none: then nothing can be said about denials
kernel_log() {
	local log
	log="$(journalctl -k -b --no-pager -o cat 2>/dev/null)" && [ -n "$log" ] || log="$(dmesg 2>/dev/null)" || return 1
	[ -n "$log" ] && printf '%s\n' "$log"
}

# unit_enabled_state <unit> -> what "systemctl is-enabled" says ("enabled", "disabled", "masked", "static"...).
#   "not-found"     there is neither a system unit nor a user unit of this name
#   "user:<state>"  no system unit, but one that each user's service manager runs: not the same as "not installed"
#   "unknown"       systemctl gave no answer; never a reason for a PASS
unit_enabled_state() {
	local s u
	s="$(systemctl is-enabled "$1" 2>/dev/null | head -n1)" || true
	if [ "$s" = not-found ]; then
		u="$(systemctl --global is-enabled "$1" 2>/dev/null | head -n1)" || true
		case "$u" in not-found) ;; "") s=unknown ;; *) s="user:${u}" ;; esac
	fi
	printf '%s\n' "${s:-unknown}"
}

# strict_probe: 0 when tor-strict really blocks. Sends one UDP datagram and one TCP connection request
# as the investigator to 192.0.2.1 (documentation address, belongs to nobody); both must be refused
# locally and counted by a reject rule of mode_policy. Root only. STRICT_DETAIL says what happened;
# 2 = not possible (no route to the outside, no user).
strict_rejects() {
	nft list chain inet osint mode_policy 2>/dev/null \
		| awk '/reject/ { for (i = 1; i < NF; i++) if ($i == "packets") n += $(i + 1) } END { print n + 0 }'
}
strict_probe() {
	local before after sent
	STRICT_DETAIL="no route to the outside"
	[ -n "$(ip -4 route show default 2>/dev/null)" ] || return 2
	getent passwd osint >/dev/null || { STRICT_DETAIL="user osint missing"; return 2; }
	before="$(strict_rejects)"
	sent="$(cd / && timeout 20 runuser -u osint -- /usr/bin/python3 -I -c '
import errno, socket
sent = []
for name, kind in (("UDP", socket.SOCK_DGRAM), ("TCP", socket.SOCK_STREAM)):
    s = socket.socket(socket.AF_INET, kind)
    s.settimeout(4)
    try:
        s.connect(("192.0.2.1", 9))
        s.send(b"x")
        sent.append(name)
    except OSError as e:
        if e.errno not in (errno.EPERM, errno.EACCES, errno.ECONNREFUSED, errno.EHOSTUNREACH):
            sent.append(f"{name} ({e})")
print(" ".join(sent) or "blocked")' 2>/dev/null)" || sent="the probe failed"
	after="$(strict_rejects)"
	STRICT_DETAIL="UDP and TCP refused, reject counter ${before} -> ${after}"
	if [ "$sent" != blocked ]; then STRICT_DETAIL="NOT blocked: ${sent}"; return 1; fi
	# shellcheck disable=SC2034 # read by the callers
	if [ "$((after - before))" -lt 2 ]; then STRICT_DETAIL="refused, but not by the tor-strict rules (counter ${before} -> ${after})"; return 1; fi
}

# wait_desktop: in a verification boot of the live system the session logs in by itself, but may come up
# after this check started: give it up to 5 minutes (once per run-all; fcitx5 starts last).
wait_desktop() {
	local i
	selftest_boot && [ -e /run/live/medium ] || return 0
	for ((i = 0; i < 60; i++)); do
		if pgrep -u osint -x xfce4-session >/dev/null && pgrep -u osint -x fcitx5 >/dev/null; then return 0; fi
		sleep 5
	done
}
