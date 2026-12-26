#!/bin/bash
# Kernel / network sysctls from /etc/sysctl.d/90-osint-hardening.conf (kept in sync by hand:
# this list is the expectation, the conf file is the implementation).
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

# "?" prefix = optional (kernel may not have the key -> WARN instead of FAIL)
expected=(
	'kernel.kptr_restrict=2'
	'kernel.dmesg_restrict=1'
	'kernel.perf_event_paranoid=3'
	'kernel.unprivileged_bpf_disabled=1'
	'net.core.bpf_jit_harden=2'
	'kernel.kexec_load_disabled=1'
	'?kernel.io_uring_disabled=2'
	'vm.unprivileged_userfaultfd=0'
	'dev.tty.ldisc_autoload=0'
	'?dev.tty.legacy_tiocsti=0'
	'kernel.sysrq=0'
	'kernel.yama.ptrace_scope=2'
	'?kernel.unprivileged_userns_clone=1'
	'kernel.randomize_va_space=2'
	'vm.mmap_rnd_bits=32'
	'?vm.mmap_rnd_compat_bits=16'
	'fs.suid_dumpable=0'
	'kernel.core_pattern=|/bin/false'
	'fs.protected_hardlinks=1'
	'fs.protected_symlinks=1'
	'fs.protected_fifos=2'
	'fs.protected_regular=2'
	'net.ipv4.ip_unprivileged_port_start=1024'
	'net.ipv4.ip_forward=0'
	'net.ipv6.conf.all.forwarding=0'
	'net.ipv4.conf.all.rp_filter=1'
	'net.ipv4.conf.default.rp_filter=1'
	'net.ipv4.conf.all.src_valid_mark=1'
	'net.ipv4.conf.all.accept_redirects=0'
	'net.ipv4.conf.default.accept_redirects=0'
	'net.ipv4.conf.all.secure_redirects=0'
	'net.ipv4.conf.default.secure_redirects=0'
	'net.ipv4.conf.all.send_redirects=0'
	'net.ipv4.conf.default.send_redirects=0'
	'net.ipv6.conf.all.accept_redirects=0'
	'net.ipv6.conf.default.accept_redirects=0'
	'net.ipv4.conf.all.accept_source_route=0'
	'net.ipv4.conf.default.accept_source_route=0'
	'net.ipv6.conf.all.accept_source_route=0'
	'net.ipv6.conf.default.accept_source_route=0'
	'net.ipv4.conf.all.log_martians=1'
	'net.ipv4.conf.default.log_martians=1'
	'net.ipv4.tcp_syncookies=1'
	'net.ipv4.tcp_rfc1337=1'
	'net.ipv4.icmp_echo_ignore_broadcasts=1'
	'net.ipv4.icmp_ignore_bogus_error_responses=1'
	'net.ipv6.conf.all.use_tempaddr=2'
	'net.ipv6.conf.default.use_tempaddr=2'
	'net.ipv4.conf.all.arp_ignore=1'
	'net.ipv4.conf.default.arp_ignore=1'
	'net.ipv4.conf.all.arp_announce=2'
	'net.ipv4.conf.default.arp_announce=2'
	'?kernel.oops_limit=100'
)

for item in "${expected[@]}"; do
	optional=0
	if [ "${item:0:1}" = "?" ]; then optional=1; item="${item:1}"; fi
	key="${item%%=*}"
	want="${item#*=}"
	id="sysctl.${key}"
	if ! got="$(sysctl_value "$key")"; then
		# Some keys (net.core.bpf_jit_harden, vm.mmap_rnd_bits) are root-only (0600): a key that
		# exists but cannot be read is "needs root", not "missing" (`osint doctor` as the user).
		if [ -e "/proc/sys/${key//.//}" ] && ! is_root; then
			skip "$id" "needs root (checked after every boot; now: sudo /usr/local/bin/osint doctor)"
			continue
		fi
		if [ "$optional" -eq 1 ]; then warn "$id" "not supported by this kernel"; else fail "$id" "key missing"; fi
		continue
	fi
	if [ "$got" = "$want" ]; then pass "$id" "$got"; else fail "$id" "is '${got}', want '${want}'"; fi
done

# rp_filter: the kernel applies the higher of "all" and the interface value. NetworkManager sets 2
# (loose) where a default route is; the strict check is the nftables chain rpf (30-firewall.sh).
loose=()
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do
	i="${f%/rp_filter}"; i="${i##*/}"
	v="$(cat "$f" 2>/dev/null)"
	[[ "$v" == [12] ]] || loose+=("$i=${v:-unreadable}")
done
if [ "${#loose[@]}" -eq 0 ]; then
	pass sysctl.rp_filter_interfaces "on for every interface (strict check: firewall.rpf)"
else
	fail sysctl.rp_filter_interfaces "off: ${loose[*]}"
fi

# user namespaces must stay usable for bubblewrap (documented trade-off)
if n="$(sysctl_value user.max_user_namespaces)" && [ "$n" -gt 0 ]; then
	pass sysctl.user.max_user_namespaces "$n (bubblewrap sandbox)"
else
	warn sysctl.user.max_user_namespaces "user namespaces unavailable: bubblewrap sandbox will not work"
fi
