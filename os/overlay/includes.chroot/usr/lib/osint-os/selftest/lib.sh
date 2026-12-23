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
	skip "$1" "needs root (checked after every boot; now: sudo osint doctor)"
	return 1
}

# sysctl_value <key> -> value on stdout (tabs/spaces squeezed); returns 1 if the key is absent.
sysctl_value() {
	local path="/proc/sys/${1//.//}"
	[ -r "$path" ] || return 1
	tr -s ' \t' ' ' <"$path"
}

# unit_state <unit> -> "active" | "inactive" | "masked" | "not-found" | other is-enabled value
unit_enabled_state() {
	local s
	s="$(systemctl is-enabled "$1" 2>/dev/null)" || true
	[ -n "$s" ] || s="not-found"
	printf '%s\n' "$s"
}
