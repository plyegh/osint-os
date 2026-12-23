#!/bin/bash
# OSINT OS full verification (role 13).
#
#   verify/run-all.sh ISO [--expect-app yes|no] [--name NAME] [--timeout S] [--skip-boot]
#                         [--reuse-boot DIR]   (reuse a finished boot-test.sh --out DIR of this ISO)
#                         [--notes FILE]       (reviewer findings, embedded verbatim in the report)
#
# 1. static ISO check (verify/static-iso-check.sh)
# 2. BIOS boot-menu screenshot (SeaBIOS -> ISOLINUX)
# 3. UEFI boot-menu screenshot (OVMF -> GRUB)
# 4. full direct-kernel boot with osint.selftest=1 (verify/boot-test.sh) + serial assertions
#    (verify/checks/check-serial.py)
# Writes verify/reports/<NAME>/report.md (+ evidence files, PNG screenshots <= 300 KB).
# NAME defaults to <parent-dir without out->-<iso-basename> (e.g. rc1-osint-os-0.1.0-amd64).
set -uo pipefail
export LC_ALL=C
HERE="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
die() { echo "run-all: $*" >&2; exit 2; }

ISO="" EXPECT_APP=yes NAME="" TIMEOUT=1800 SKIP_BOOT=0 REUSE_BOOT="" NOTES=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		--expect-app) EXPECT_APP="$2"; shift 2 ;;
		--name) NAME="$2"; shift 2 ;;
		--timeout) TIMEOUT="$2"; shift 2 ;;
		--skip-boot) SKIP_BOOT=1; shift ;;
		--reuse-boot) REUSE_BOOT="$(readlink -f "$2")"; shift 2 ;;
		--notes) NOTES="$2"; shift 2 ;;
		-h|--help) sed -n '2,13p' "$0"; exit 0 ;;
		-*) die "unknown option $1" ;;
		*) ISO="$(readlink -f "$1")"; shift ;;
	esac
done
[ -n "$ISO" ] && [ -f "$ISO" ] || die "usage: run-all.sh ISO [--expect-app yes|no]"
parent="$(basename "$(dirname "$ISO")")"
NAME="${NAME:-${parent#out-}-$(basename "$ISO" .iso)}"  # no out-* prefix: .gitignore ignores out-*/
[[ "$NAME" =~ ^[A-Za-z0-9._-]+$ ]] || die "bad report name"
REP="$REPO/verify/reports/$NAME"
SCR="/tmp/verify/run-$NAME"
if [ -n "$REUSE_BOOT" ]; then
	grep -qx "ISO=$ISO" "$REUSE_BOOT/result.env" 2>/dev/null || die "--reuse-boot dir is not a boot of $ISO"
	cp -a "$REUSE_BOOT" /tmp/verify/reuse-boot.$$ || die "cannot copy $REUSE_BOOT"
	REUSE_BOOT=/tmp/verify/reuse-boot.$$
fi
rm -rf "$REP" "$SCR"; mkdir -p "$REP" "$SCR"
log() { printf '[run-all %s] %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$SCR/run.log" >&2; }
T_START=$(date +%s)
# fitpng SRC DST: copy a PNG, downscaling until it is <= 300 000 bytes
fitpng() {
	python3 -I -c '
import os, sys
from PIL import Image
src, dst = sys.argv[1], sys.argv[2]
img, scale = Image.open(src).convert("RGB"), 1.0
while True:
    im = img if scale == 1.0 else img.resize((int(img.width * scale), int(img.height * scale)))
    im.save(dst, optimize=True)
    if os.path.getsize(dst) <= 300000 or scale < 0.3:
        break
    scale *= 0.9
' "$1" "$2"
}

# ---- 1. static ----------------------------------------------------------------------------
log "static check"
t=$(date +%s)
"$HERE/static-iso-check.sh" "$ISO" --expect-app "$EXPECT_APP" --out "$SCR/static" >"$SCR/static.txt" 2>"$SCR/static.err"
static_rc=$?
T_STATIC=$(( $(date +%s) - t ))
cp "$SCR/static.txt" "$REP/static-check.txt"
for f in setuid.txt world-writable.txt sudoers-active.txt sources.list el-torito.txt iso.sha256 masked.txt sysv-start-links.txt; do
	[ -f "$SCR/static/$f" ] && cp "$SCR/static/$f" "$REP/static-$f"
done
grep -E '\.wants/' "$SCR/static/wants.txt" 2>/dev/null | grep '^/etc/' >"$REP/static-enabled-units.txt" || true

# ---- 2/3. boot menus ----------------------------------------------------------------------
menu() { # fw-flag label
	log "boot menu: $2"
	local t; t=$(date +%s)
	if "$HERE/boot-test.sh" "$ISO" --mode menu $1 --out "$SCR/menu-$2" >"$SCR/menu-$2.log" 2>&1 && [ -s "$SCR/menu-$2/menu-1.png" ]; then
		fitpng "$SCR/menu-$2/menu-1.png" "$REP/menu-$2.png"
		eval "MENU_${2^^}=ok"
	else
		eval "MENU_${2^^}=fail"
	fi
	eval "T_MENU_${2^^}=$(( $(date +%s) - t ))"
}
ISO_ARCH="$(sed -n 's/^INFO iso.arch //p' "$SCR/static.txt")"
if [ "$ISO_ARCH" = arm64 ]; then MENU_BIOS=ok T_MENU_BIOS=n/a; else menu "" bios; fi   # arm64: UEFI only
menu "--uefi" uefi

# ---- 4. full boot + self-test ------------------------------------------------------------
BOOT_RC=skip
if [ "$SKIP_BOOT" -eq 0 ]; then
	if [ -n "$REUSE_BOOT" ]; then
		log "reusing boot results from an earlier boot-test.sh run of this ISO"
		mv "$REUSE_BOOT" "$SCR/boot"; BOOT_RC=0
		echo "REUSED_BOOT=yes" >>"$SCR/boot/result.env"
	else
		log "full boot with self-test (TCG; timeout ${TIMEOUT}s)"
		"$HERE/boot-test.sh" "$ISO" --mode kernel --timeout "$TIMEOUT" --out "$SCR/boot" >"$SCR/boot.log" 2>&1
		BOOT_RC=$?
	fi
	# serial log: strip ANSI and collapse the systemd "A start job is running" spinner
	python3 -I - "$SCR/boot/serial.log" "$REP/serial.log" <<'EOF'
import re, sys
raw = open(sys.argv[1], "rb").read(64 * 1024 * 1024).decode("utf-8", "replace")
t = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]", "", raw).replace("\r", "\n")
out, prev = [], None
for ln in t.split("\n"):
    ln = ln.rstrip()
    key = re.sub(r"[* ]*\]? ?\(\d+ of \d+\) |\(\d+(min )?\s?\d*s / .*?\)|\d+(min)? ?\d+s", "", ln)
    if "Job " in ln and "running" in ln and key == prev:
        continue
    prev = key if "Job " in ln else None
    if ln:
        out.append(ln)
open(sys.argv[2], "w").write("\n".join(out) + "\n")
EOF
	python3 -I "$HERE/checks/check-serial.py" "$SCR/boot/serial.log" --expect-app "$EXPECT_APP" \
		--required "$HERE/expectations/selftest-required.txt" >"$REP/serial-check.txt" 2>&1
	SERIAL_RC=$?
	cp "$SCR/boot/result.env" "$REP/boot-result.env" 2>/dev/null
	# screenshots: the final (desktop) one, the one at self-test time, and up to two mid-boot
	for f in final at-selftest; do [ -f "$SCR/boot/$f.png" ] && fitpng "$SCR/boot/$f.png" "$REP/boot-$f.png"; done
	mapfile -t mids < <(ls "$SCR"/boot/boot-*s.png 2>/dev/null | sort -V)
	if [ "${#mids[@]}" -gt 0 ]; then
		fitpng "${mids[0]}" "$REP/$(basename "${mids[0]}")"
		mid="${mids[$(( ${#mids[@]} / 2 ))]}"
		[ "${#mids[@]}" -gt 2 ] && fitpng "$mid" "$REP/$(basename "$mid")"
	fi
fi
T_TOTAL=$(( $(date +%s) - T_START ))
dm_na=""; [ -n "$(sed -n 's/^T_DISPLAY_MANAGER_S=//p' "$REP/boot-result.env" 2>/dev/null)" ] || dm_na="n/a — no 'Started lightdm' line (systemd stops console status once the serial getty starts)"

# ---- report ----------------------------------------------------------------------------------
envv() { sed -n "s/^$1=//p" "$REP/boot-result.env" 2>/dev/null | head -1; }
st() { case "$1" in 0|ok) echo PASS ;; skip) echo SKIPPED ;; *) echo FAIL ;; esac; }
size=$(stat -c %s "$ISO")
sha=$(cut -d' ' -f1 "$SCR/static/iso.sha256" 2>/dev/null)
nline() { grep -cE "^$1 " "$2" 2>/dev/null; }
{
	echo "# OSINT OS verification report — \`$NAME\`"
	echo
	echo "Generated by \`verify/run-all.sh\` (role ⑬) on $(date -u +'%Y-%m-%d %H:%M UTC'), repo commit \`$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null)\`."
	echo
	echo "| | |"
	echo "|---|---|"
	echo "| ISO | \`$ISO\` |"
	echo "| Size | $size bytes ($(awk -v s="$size" 'BEGIN{printf "%.2f GiB", s/1073741824}')) |"
	echo "| SHA-256 | \`$sha\` |"
	echo "| App payload expected | $EXPECT_APP |"
	echo "| Host | $(nproc) CPUs, no KVM → QEMU **TCG** ($(sed -n 's/^QEMU_VERSION=//p' "$SCR/menu-uefi/result.env" 2>/dev/null)); guest 2 vCPU / 4096 MB |"
	echo
	echo "## Summary"
	echo
	echo "| Item | Result | Evidence |"
	echo "|---|---|---|"
	echo "| Static ISO check | $(st $static_rc) ($(nline PASS "$REP/static-check.txt") pass, $(nline FAIL "$REP/static-check.txt") fail, $(nline WARN "$REP/static-check.txt") warn, $(nline NA "$REP/static-check.txt") n/a) | [static-check.txt](static-check.txt) |"
	[ "$ISO_ARCH" = arm64 ] || echo "| BIOS boot (SeaBIOS → ISOLINUX menu) | $(st "$MENU_BIOS") | [menu-bios.png](menu-bios.png) |"
	echo "| UEFI boot (OVMF → GRUB menu) | $(st "$MENU_UEFI") | [menu-uefi.png](menu-uefi.png) |"
	if [ "$BOOT_RC" != skip ]; then
		echo "| Full boot + self-test | $(envv RESULT) | [serial.log](serial.log), [serial-check.txt](serial-check.txt) |"
		fnb="$(envv FINAL_NONBLACK)"
		if awk -v n="${fnb:-0}" 'BEGIN{exit !(n >= 0.30)}'; then dres="desktop-like screen (non-black ${fnb}); review the PNG"
		else dres="FAIL: no desktop-like screen (non-black ${fnb:-n/a})"; fi
		echo "| GUI reached (screenshot) | $dres | [boot-final.png](boot-final.png) |"
		echo "| Serial assertions | $(st $SERIAL_RC) ($(nline PASS "$REP/serial-check.txt") pass, $(nline FAIL "$REP/serial-check.txt") fail, $(nline WARN "$REP/serial-check.txt") warn, $(nline NA "$REP/serial-check.txt") n/a) | [serial-check.txt](serial-check.txt) |"
	else
		echo "| Full boot + self-test | SKIPPED | — |"
	fi
	echo
	echo "## Timings (TCG — NOT representative of KVM/real hardware)"
	echo
	echo "| Phase | Seconds |"
	echo "|---|---|"
	echo "| Static check | $T_STATIC |"
	echo "| BIOS menu run | ${T_MENU_BIOS:-} |"
	echo "| UEFI menu run | ${T_MENU_UEFI:-} |"
	if [ "$BOOT_RC" != skip ]; then
		echo "| Power-on → display manager started (serial) | $(envv T_DISPLAY_MANAGER_S)${dm_na:-} |"
		echo "| Power-on → first desktop-like screenshot (30 s polling) | $(envv T_DESKTOP_LIKE_S) |"
		echo "| Power-on → \`OSINT-SELFTEST:\` summary (serial) | $(envv T_SELFTEST_S) |"
		echo "| Full boot run incl. settle + poweroff | $(envv ELAPSED_S) (poweroff: $(envv POWEROFF)) |"
	fi
	echo "| Whole suite | $T_TOTAL$([ "$(envv REUSED_BOOT)" = yes ] && echo ' (boot results reused from an earlier run of the same ISO)') |"
	echo
	echo "Guidelines §10 budgets (boot→GUI ≤ 30 s, idle RAM ≤ 1.5 GB) cannot be judged here: no KVM,"
	echo "and the guest has no agent to report RAM. They are **N/A** in this report, not PASS."
	echo
	echo "## Static check"
	echo
	echo '```'
	cat "$REP/static-check.txt"
	echo '```'
	echo
	echo "Set[ug]id files vs [\`verify/expectations/setuid-baseline.txt\`](../../expectations/setuid-baseline.txt): [static-setuid.txt](static-setuid.txt)."
	echo
	if [ "$BOOT_RC" != skip ]; then
		echo "## Boot"
		echo
		echo "Kernel command line used (shipped \`live-amd64\` entry + test params):"
		echo
		echo '```'
		envv CMDLINE
		echo '```'
		echo
		echo "Hardening params missing from the shipped default entry: \`$(envv HARDEN_MISSING)\` (empty = none)."
		echo
		echo '```'
		cat "$REP/serial-check.txt"
		echo '```'
		echo
		echo "### Screenshots"
		echo
		for f in "$REP"/menu-bios.png "$REP"/menu-uefi.png "$REP"/boot-*.png; do
			[ -f "$f" ] && echo "- $(basename "$f"): ![]($(basename "$f"))"
		done
	fi
	echo
	if [ -n "$NOTES" ] && [ -f "$NOTES" ]; then
		echo "## Reviewer findings"
		echo
		cat "$NOTES"
		echo
	fi
	echo "## Notes"
	echo
	echo "- \`quiet\` is part of the shipped cmdline, so only kernel messages of level ≤ err reach the serial"
	echo "  console; in-guest state (lockdown, AppArmor profiles, nftables) is taken from the self-test lines."
	echo "- Networking: QEMU user-mode NAT, no hostfwd (nothing inbound)."
} >"$REP/report.md"
log "report: $REP/report.md"
[ "$static_rc" -eq 0 ] && [ "$MENU_BIOS" = ok ] && [ "$MENU_UEFI" = ok ] && { [ "$BOOT_RC" = skip ] || [ "${SERIAL_RC:-1}" -eq 0 ]; }
