# shellcheck shell=bash
# Helpers for OSINT OS self-test checks (sourced by checks.d/*.sh; role 3, verified by role 13).
# Each check prints lines "PASS|FAIL|WARN <id> <detail>"; ids are stable (HARDENING.md).

pass() { printf 'PASS %s %s\n' "$1" "${2:-}"; }
fail() { printf 'FAIL %s %s\n' "$1" "${2:-}"; }
warn() { printf 'WARN %s %s\n' "$1" "${2:-}"; }

is_root() { [ "$(id -u)" -eq 0 ]; }

# needs_root <id>: prints WARN and returns 1 when not root.
needs_root() {
	if is_root; then return 0; fi
	warn "$1" "skipped: needs root (run: sudo osint doctor)"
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
