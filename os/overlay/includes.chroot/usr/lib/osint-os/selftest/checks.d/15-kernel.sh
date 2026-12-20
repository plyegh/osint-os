#!/bin/bash
# Kernel command line hardening (set by os/build.sh, role 2) and kernel lockdown.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

# Must match HARDEN= in os/build.sh.
params=(slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 randomize_kstack_offset=on
	vsyscall=none debugfs=off pti=on lockdown=integrity apparmor=1 security=apparmor)

read -r -a cmdline </proc/cmdline
for p in "${params[@]}"; do
	found=0
	for t in "${cmdline[@]}"; do
		if [ "$t" = "$p" ]; then found=1; break; fi
	done
	if [ "$found" -eq 1 ]; then pass "cmdline.${p%%=*}" "$p"; else fail "cmdline.${p%%=*}" "missing '$p' on kernel command line"; fi
done

lf=/sys/kernel/security/lockdown
if [ -r "$lf" ]; then
	mode="$(grep -o '\[[a-z]*\]' "$lf" | tr -d '[]')"
	case "$mode" in
		integrity|confidentiality) pass kernel.lockdown "$mode" ;;
		*) fail kernel.lockdown "lockdown is '${mode:-unknown}'" ;;
	esac
else
	fail kernel.lockdown "$lf not available"
fi

if [ -d /sys/kernel/debug ] && mountpoint -q /sys/kernel/debug 2>/dev/null && [ -n "$(ls -A /sys/kernel/debug 2>/dev/null)" ]; then
	fail kernel.debugfs "debugfs is mounted and populated"
else
	pass kernel.debugfs "not available"
fi

# Installed systems boot through their own GRUB: the drop-in written by os/build.sh must carry
# the same list (it is what makes /proc/cmdline above correct after a reboot).
G=/etc/default/grub.d/90-osint-hardening.cfg
if [ -r "$G" ]; then
	gmiss=()
	for p in "${params[@]}"; do grep -qE "(^|[ \"])${p}([ \"]|$)" "$G" || gmiss+=("$p"); done
	if [ "${#gmiss[@]}" -eq 0 ]; then pass kernel.grub_dropin "$G carries the hardened command line"
	else fail kernel.grub_dropin "$G lacks: ${gmiss[*]}"; fi
else
	fail kernel.grub_dropin "$G missing (installed systems would boot without hardening)"
fi
