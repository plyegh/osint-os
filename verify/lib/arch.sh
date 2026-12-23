# shellcheck shell=bash
# Architecture-specific parts of the QEMU tests (role 13). Sourced; call `iso_arch_setup ISO REPO`.
# Sets ISO_ARCH, QEMU_BIN, HARDEN (list from os/build.sh), SERIAL_TTY, FW_CODE, FW_VARS (UEFI) and the
# arrays QEMU_MACHINE (machine, CPU, display, input) and - per ISO file - QEMU_CDROM.
# amd64 keeps the PC machine with SeaBIOS/OVMF. arm64 mirrors UTM on Apple Silicon: "virt" machine,
# UEFI only, virtio-gpu, USB keyboard/tablet, installation medium on a USB CD drive.
# shellcheck disable=SC2034,SC2054  # used by the sourcing script; commas are QEMU option syntax
iso_arch_setup() {
	local iso="$1" repo="$2" list
	list="$(xorriso -osirrox on -indev "$iso" -find /boot/grub -maxdepth 1 2>/dev/null || true)"
	if grep -q "/arm64-efi'" <<<"$list"; then ISO_ARCH=arm64; else ISO_ARCH=amd64; fi
	if [ "$ISO_ARCH" = arm64 ]; then
		QEMU_BIN=qemu-system-aarch64 SERIAL_TTY=ttyAMA0
		HARDEN="$(sed -n 's/^HARDEN_ARM64="\(.*\)"$/\1/p' "$repo/os/build.sh")"
		FW_CODE=/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd FW_VARS=/usr/share/AAVMF/AAVMF_VARS.fd
		[ -f "$FW_CODE" ] || FW_CODE=/usr/share/AAVMF/AAVMF_CODE.fd
		QEMU_MACHINE=(-machine virt,gic-version=3 -accel tcg,thread=multi -cpu neoverse-n1
			-device virtio-gpu-pci -device qemu-xhci -device usb-kbd -device usb-tablet)
		QEMU_CDROM=(-drive "file=$iso,media=cdrom,readonly=on,if=none,id=cd0,format=raw"
			-device usb-storage,drive=cd0,removable=on,bootindex=1)
	else
		QEMU_BIN=qemu-system-x86_64 SERIAL_TTY=ttyS0
		HARDEN="$(sed -n 's/^HARDEN="\(.*\)"$/\1/p' "$repo/os/build.sh")"
		FW_CODE=/usr/share/OVMF/OVMF_CODE_4M.fd FW_VARS=/usr/share/OVMF/OVMF_VARS_4M.fd
		QEMU_MACHINE=(-machine pc -accel tcg,thread=multi -cpu max -vga std)
		QEMU_CDROM=(-drive "file=$iso,media=cdrom,readonly=on,if=ide,index=2")
	fi
	[ -n "$HARDEN" ] || { echo "arch.sh: no hardening list for $ISO_ARCH in os/build.sh" >&2; return 1; }
	command -v "$QEMU_BIN" >/dev/null || { echo "arch.sh: missing $QEMU_BIN" >&2; return 1; }
}

# First command line in GRUB config $1 whose kernel path matches $2 (arm64 has no ISOLINUX menu).
# ${iso_path} is only set by GRUB for loopback boots: drop the empty findiso= argument.
grub_append() {
	awk -v k="$2" '$1=="linux" && $2 ~ k { $1=""; $2=""; sub(/^ +/,""); print; exit }' "$1" \
		| sed -E 's/ ?findiso=\$\{iso_path\}//'
}
