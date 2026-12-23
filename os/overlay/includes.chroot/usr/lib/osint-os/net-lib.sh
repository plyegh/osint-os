# shellcheck shell=sh
# OSINT OS (role 3): network-mode rules shared by the root helpers that download something
# (autoupdate, secwatch-apt-update, osint-update, install-tool, ai/install-cli). Sourced, POSIX sh.
#
# In both Tor modes APT and curl go through Tor's SOCKS port with names resolved by Tor (socks5h).
# There is no fallback to a direct connection: if Tor does not answer, the download fails.

OSINT_APT_TOR_CONF=/usr/lib/osint-os/apt-tor.conf

# direct | tor | tor-strict | unknown (missing or invalid state file)
osint_net_mode() {
	_m="$(head -c 16 "${OSINT_NET_MODE_FILE:-/run/osint-os/net-mode}" 2>/dev/null | tr -cd 'a-z-')" || _m=""
	case "$_m" in direct | tor | tor-strict) echo "$_m" ;; *) echo unknown ;; esac
}

# Prepare the environment for apt-get and curl. 0 = go ahead, 1 = no downloads (unknown mode).
osint_net_setup() {
	unset APT_CONFIG ALL_PROXY all_proxy HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy
	case "$(osint_net_mode)" in
		direct) return 0 ;;
		tor | tor-strict)
			[ -r "$OSINT_APT_TOR_CONF" ] || return 1
			# read by apt before its other files; they contain no proxy (selftest apt.no_build_proxy)
			APT_CONFIG="$OSINT_APT_TOR_CONF"
			ALL_PROXY="socks5h://osint-update@127.0.0.1:9050"
			export APT_CONFIG ALL_PROXY
			return 0 ;;
		*) return 1 ;;
	esac
}
