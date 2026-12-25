#!/bin/bash
# Kernel command line hardening (set by os/build.sh, role 2) and kernel lockdown.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

# Must match HARDEN= in os/build.sh (also written to the installed system's GRUB drop-in,
# checked below). Line 3: IOMMU / DMA protection; lines 4-5: CPU side-channel mitigations,
# KVM NX huge pages, no trust in CPU/bootloader RNG seeds.
params=(slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 randomize_kstack_offset=on
	vsyscall=none ia32_emulation=0 debugfs=off pti=on lockdown=integrity apparmor=1 security=apparmor
	intel_iommu=on amd_iommu=force_isolation iommu=force iommu.strict=1 iommu.passthrough=0 efi=disable_early_pci_dma
	"mitigations=auto,nosmt" spectre_v2=on spec_store_bypass_disable=on "l1tf=full,force" "mds=full,nosmt" tsx=off
	"tsx_async_abort=full,nosmt" kvm.nx_huge_pages=force random.trust_cpu=off random.trust_bootloader=off)

if [ "$(uname -m)" = aarch64 ]; then
	# Must match HARDEN_ARM64= in os/build.sh (kpti / ssbd are the arm64 spellings of pti / SSBD).
	params=(slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 randomize_kstack_offset=on
		debugfs=off kpti=1 lockdown=integrity apparmor=1 security=apparmor
		iommu.strict=1 iommu.passthrough=0 efi=disable_early_pci_dma
		"mitigations=auto,nosmt" ssbd=force-on random.trust_cpu=off random.trust_bootloader=off)
fi

read -r -a cmdline </proc/cmdline
# An installed system that its owner set up for 32-bit programs keeps them (update to 0.8.0).
if [ -n "$(dpkg --print-foreign-architectures 2>/dev/null)" ] && [[ " ${cmdline[*]} " != *" ia32_emulation=0 "* ]]; then
	for i in "${!params[@]}"; do [ "${params[$i]}" != ia32_emulation=0 ] || unset "params[$i]"; done
	why="$(kept_reason ia32-emulation)" || why="packages of another architecture are allowed (dpkg --print-foreign-architectures)"
	info kernel.ia32 "32-bit programs are possible: ${why}"
fi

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
	for p in "${params[@]}"; do grep -qE "(^|[ \"])${p//./\\.}([ \"]|$)" "$G" || gmiss+=("$p"); done
	if [ "${#gmiss[@]}" -eq 0 ]; then pass kernel.grub_dropin "$G carries the hardened command line"
	else fail kernel.grub_dropin "$G lacks: ${gmiss[*]}"; fi
else
	fail kernel.grub_dropin "$G missing (installed systems would boot without hardening)"
fi

# ---- CPU vulnerabilities (what the kernel reports after the mitigations above) -------------
# "Not affected" / "Mitigation: ..." = PASS, "Vulnerable..." = FAIL, anything else = WARN
# (also WARN: a "Mitigation" line with a vulnerable sub-part, e.g. "BHI: Vulnerable").
# Exception: in a VM the guest kernel can only use CPU features / microcode the hypervisor
# exposes. Under QEMU TCG (pure emulation, systemd-detect-virt = qemu) the emulated CPU lacks
# most mitigation features (SSBD, MD_CLEAR, IBRS...), and under KVM/VMware/VirtualBox a host
# without current microcode or a CPU model without feature passthrough gives "Vulnerable: ...
# no microcode". Those cannot be fixed inside the guest, so they are INFO (fix on the host:
# update host microcode/hypervisor, use a host-passthrough CPU model). On bare metal, or in a
# VM where the needed CPU flag IS present, "Vulnerable" stays FAIL.
virt="$(systemd-detect-virt 2>/dev/null)" || virt=none
in_vm=0
if [ "$virt" != none ] || grep -qw hypervisor /proc/cpuinfo 2>/dev/null; then in_vm=1; fi
cpuflags=" $(grep -m1 '^flags' /proc/cpuinfo 2>/dev/null | cut -d: -f2) "
has_flag() { local f; for f in "$@"; do case "$cpuflags" in *" $f "*) return 0 ;; esac; done; return 1; }
# 0 if the CPU (as seen by this kernel) has a feature the mitigation of vulnerability $1 needs.
needed_flag_present() {
	case "$1" in
		spec_store_bypass) has_flag ssbd virt_ssbd amd_ssbd ;;
		mds|tsx_async_abort|mmio_stale_data|reg_file_data_sampling) has_flag md_clear ;;
		spectre_v2|retbleed|spectre_v2_user) has_flag ibpb ibrs ibrs_enhanced ;;
		l1tf) has_flag flush_l1d ;;
		srbds|gather_data_sampling|spec_rstack_overflow) return 1 ;;   # microcode-only, no cpuinfo flag
		*) return 1 ;;
	esac
}
VD=/sys/devices/system/cpu/vulnerabilities
if [ -n "$(ls -A "$VD" 2>/dev/null)" ]; then
	for f in "$VD"/*; do
		[ -r "$f" ] || continue
		v="$(basename "$f")"
		line="$(head -c 300 "$f" | tr -d '\n' | tr -cd '[:print:]')"
		case "$line" in
			Mitigation*[Vv]ulnerable*)
				# mitigated, but a sub-part is not (e.g. "...; BHI: Vulnerable", "SMT vulnerable")
				if [ "$in_vm" -eq 1 ]; then info "cpu.vuln.${v}" "$line"; else warn "cpu.vuln.${v}" "$line"; fi ;;
			"Not affected"*|Mitigation*) pass "cpu.vuln.${v}" "$line" ;;
			Vulnerable*)
				if [ "$virt" = qemu ]; then
					info "cpu.vuln.${v}" "${line} (QEMU TCG emulated CPU lacks the feature; re-test on KVM / hardware)"
				elif [ "$in_vm" -eq 1 ] && { case "$line" in *[Mm]icrocode*) true ;; *) false ;; esac || ! needed_flag_present "$v"; }; then
					info "cpu.vuln.${v}" "${line} (hypervisor ${virt} does not expose the CPU feature/microcode: update the host, use a host-passthrough CPU model)"
				else
					fail "cpu.vuln.${v}" "$line"
				fi ;;
			*) warn "cpu.vuln.${v}" "${line:-empty}" ;;
		esac
	done
else
	warn cpu.vuln "$VD not available"
fi

# DMA protection is only active when an IOMMU exists: VMs usually have no virtual IOMMU (INFO; with intel_iommu=on / iommu=force it is used wherever there is one).
if [ -n "$(ls -A /sys/class/iommu 2>/dev/null)" ]; then
	pass kernel.iommu "IOMMU active ($(ls /sys/class/iommu | head -n 3 | tr '\n' ' '))"
else
	info kernel.iommu "no IOMMU exposed (common in VMs): DMA isolation inactive"
fi

# Secure Boot has to be off: GRUB and the kernel of the image are not signed (docs/INSTALL.md).
sb="$(od -An -t u1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -d ' ')"
case "$sb" in
	1) info kernel.secure_boot "on" ;;
	0) info kernel.secure_boot "off: somebody with access to the disk could change the files that start the system" ;;
	*) info kernel.secure_boot "not available (BIOS start, or a virtual machine without it)" ;;
esac
