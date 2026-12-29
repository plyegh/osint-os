#!/bin/bash
# OSINT OS static ISO check (role 13) — no boot needed.
#
#   verify/static-iso-check.sh ISO [--expect-app yes|no] [--out DIR] [--keep]
#
# Prints one line per check:  PASS|FAIL|WARN|NA|INFO <id> <detail>
# and writes evidence files to --out (default /tmp/verify/static-<iso-basename>):
#   listing.txt (unsquashfs -lln), setuid.txt, world-writable.txt, sudoers-active.txt,
#   wants.txt, masked.txt, sources.list, iso.sha256
# --expect-app no marks application-payload checks NA (for test ISOs built without the payload);
# it never turns a FAIL of any other check into a PASS.
# Exit: 0 = no FAIL, 1 = at least one FAIL, 2 = setup error.
set -uo pipefail
export LC_ALL=C

HERE="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
die() { echo "static-iso-check: $*" >&2; exit 2; }

ISO="" EXPECT_APP=yes OUT="" KEEP=0
while [ "$#" -gt 0 ]; do
	case "$1" in
		--expect-app) EXPECT_APP="$2"; shift 2 ;;
		--out) OUT="$2"; shift 2 ;;
		--keep) KEEP=1; shift ;;
		-h|--help) sed -n '2,14p' "$0"; exit 0 ;;
		-*) die "unknown option $1" ;;
		*) ISO="$1"; shift ;;
	esac
done
[ -n "$ISO" ] && [ -f "$ISO" ] || die "usage: static-iso-check.sh ISO [--expect-app yes|no] [--out DIR]"
case "$EXPECT_APP" in yes|no) ;; *) die "--expect-app yes|no" ;; esac
for t in xorriso unsquashfs sha256sum python3; do command -v "$t" >/dev/null || die "missing $t"; done

NAME="$(basename "$ISO" .iso)"
OUT="${OUT:-/tmp/verify/static-$NAME}"
mkdir -p "$OUT" /tmp/verify
WORK="$(mktemp -d /tmp/verify/static.XXXXXX)"
cleanup() { [ "$KEEP" -eq 1 ] && echo "kept $WORK" >&2 || rm -rf "$WORK"; }
trap cleanup EXIT

NFAIL=0
r() { # r STATUS ID DETAIL
	printf '%s %s %s\n' "$1" "$2" "${3:-}"
	[ "$1" = FAIL ] && NFAIL=$((NFAIL + 1))
	return 0
}
app() { # app-dependent result: NA when the payload is not expected
	if [ "$EXPECT_APP" = no ] && [ "$1" = FAIL ]; then r NA "$2" "(no app payload expected) $3"; else r "$@"; fi
}

# ---- ISO-level -------------------------------------------------------------------------------
size=$(stat -c %s "$ISO")
limit=$((2 * 1024 * 1024 * 1024))
if [ "$size" -lt "$limit" ]; then r PASS iso.size "$size bytes < 2 GiB ($limit)"
else r FAIL iso.size "$size bytes >= 2 GiB ($limit) — guidelines §10 release-file limit"; fi
sha=$(sha256sum "$ISO" | cut -d' ' -f1)
echo "$sha  $(basename "$ISO")" >"$OUT/iso.sha256"
r INFO iso.sha256 "$sha"
if [ -f "$ISO.sha256" ]; then
	if [ "$(cut -d' ' -f1 "$ISO.sha256")" = "$sha" ]; then r PASS iso.sha256_file "matches $(basename "$ISO").sha256"
	else r FAIL iso.sha256_file "does not match $(basename "$ISO").sha256"; fi
else r WARN iso.sha256_file "no $(basename "$ISO").sha256 next to the ISO"; fi

ISO_ARCH=amd64
# No "| grep -q" in this file: with pipefail its early exit can turn "found" into "not found".
if [[ "$(xorriso -osirrox on -indev "$ISO" -find /boot/grub -maxdepth 1 2>/dev/null)" == *arm64-efi* ]]; then ISO_ARCH=arm64; fi
r INFO iso.arch "$ISO_ARCH"
et="$(xorriso -indev "$ISO" -report_el_torito plain 2>/dev/null)"
printf '%s\n' "$et" >"$OUT/el-torito.txt"
if [ "$ISO_ARCH" = arm64 ]; then
	if grep -qE 'El Torito boot img : +[0-9]+ +UEFI +y' <<<"$et"; then r PASS iso.el_torito "bootable UEFI El Torito entry (arm64 has no BIOS)"
	else r FAIL iso.el_torito "missing UEFI El Torito entry"; fi
elif grep -qE 'El Torito boot img : +[0-9]+ +BIOS +y' <<<"$et" && grep -qE 'El Torito boot img : +[0-9]+ +UEFI +y' <<<"$et"; then
	r PASS iso.el_torito "bootable BIOS + UEFI El Torito entries (el-torito.txt)"
else r FAIL iso.el_torito "missing BIOS or UEFI El Torito entry"; fi

ISOX="$WORK/isofiles"; mkdir -p "$ISOX"
# one xorriso run per file: a missing file (arm64 has no /isolinux) aborts the rest of a run
while read -r from to; do
	xorriso -osirrox on -indev "$ISO" -extract "$from" "$ISOX/$to" >/dev/null 2>&1
done <<'EOF'
/isolinux/live.cfg live.cfg
/isolinux/splash.png isolinux-splash.png
/boot/grub/grub.cfg grub.cfg
/boot/grub/theme/theme.txt grub-theme.txt
/boot/grub/splash.png grub-splash.png
/.disk/info disk-info
/install/gtk/initrd.gz gtk-initrd.gz
EOF
cp "$ISOX"/*.cfg "$OUT/" 2>/dev/null
# Boot-entry hardening: every *live* entry must carry the os/build.sh HARDEN list.
HV=HARDEN; [ "$ISO_ARCH" = amd64 ] || HV=HARDEN_ARM64
HARDEN="$(sed -n "s/^$HV=\"\(.*\)\"\$/\1/p" "$REPO/os/build.sh")"
[ -n "$HARDEN" ] || die "no $HV list in os/build.sh"
check_entries() { # file kind
	local f="$1" kind="$2" bad=""
	[ -s "$f" ] || { r FAIL "boot.$kind.hardening" "$kind config missing on ISO"; return; }
	while IFS= read -r line; do
		local missing=""
		for p in $HARDEN; do case " $line " in *" $p "*) ;; *) missing+=" $p" ;; esac; done
		[ -z "$missing" ] || bad+="[$(cut -c1-60 <<<"$line" | tr -s ' \t' ' ')… lacks:$missing] "
	done < <(if [ "$kind" = isolinux ]; then grep -E '^\s*append .*boot=live' "$f"; else grep -E '^\s*linux\s+/live/' "$f"; fi)
	if [ -z "$bad" ]; then r PASS "boot.$kind.hardening" "all live entries carry the os/build.sh HARDEN list"
	else r FAIL "boot.$kind.hardening" "$bad"; fi
}
[ "$ISO_ARCH" = arm64 ] || check_entries "$ISOX/live.cfg" isolinux
check_entries "$ISOX/grub.cfg" grub
if grep -qE '^\s*(append|linux) .*(username|hostname)=kali' "$ISOX/live.cfg" "$ISOX/grub.cfg" 2>/dev/null; then
	r FAIL boot.isolinux.username "a boot menu has entries with username=kali/hostname=kali (osint expected)"
else r PASS boot.isolinux.username "no username=kali entries"; fi
# "Tor only" entry in every menu, and no login without a password on the text consoles (0.4.0).
bad=""
for f in live.cfg grub.cfg; do
	[ "$ISO_ARCH$f" != arm64live.cfg ] || continue
	[ "$(grep -Ec '^\s*(append|linux)\s.*boot=live.* osint\.net=tor-strict' "$ISOX/$f" 2>/dev/null)" = 1 ] || bad+=" $f"
done
if [ -z "$bad" ]; then r PASS boot.tor_only_entry "live entry with osint.net=tor-strict in every menu"
else r FAIL boot.tor_only_entry "missing in:$bad"; fi
if [ -n "$(grep -hE '^\s*(append|linux)\s.*boot=live' "$ISOX/live.cfg" "$ISOX/grub.cfg" 2>/dev/null | grep -v ' live-config\.nottyautologin ')" ]; then
	r FAIL boot.tty_autologin "live entry without live-config.nottyautologin"
else r PASS boot.tty_autologin "no automatic login on tty1-6"; fi
# Easy installer: both menus offer it, it loads the shipped preseed, and the preseed never
# contains the user's secrets or a pre-answered "erase the disk" confirmation.
xorriso -osirrox on -indev "$ISO" -extract /boot/grub/install_start.cfg "$ISOX/install_start.cfg" \
	-extract /preseed/osint-easy.cfg "$ISOX/osint-easy.cfg" -extract /preseed/osint-pick-disk.sh "$ISOX/osint-pick-disk.sh" \
	>/dev/null 2>&1 || true
if { [ "$ISO_ARCH" = arm64 ] || grep -q 'file=/cdrom/preseed/osint-easy.cfg' "$ISOX/live.cfg" 2>/dev/null; } \
	&& grep -q 'file=/cdrom/preseed/osint-easy.cfg' "$ISOX/install_start.cfg" 2>/dev/null; then
	r PASS install.menu "every boot menu ($ISO_ARCH) has 'Install OSINT OS (easy ...)'"
else r FAIL install.menu "easy-install entry missing from isolinux/live.cfg or boot/grub/install_start.cfg"; fi
# The UEFI theme shows six entries without a hint at more: the easy installer must be one of them.
above="$(awk '/^source[[:space:]]+\/boot\/grub\/install_start\.cfg/ {print n + 0; exit} /^menuentry / {n++}' "$ISOX/grub.cfg" 2>/dev/null)"
if [ "${above:-99}" -le 5 ]; then r PASS install.menu_visible "easy installer is UEFI menu entry $((above + 1)) of 6 on the first screen"
else r FAIL install.menu_visible "easy installer is below the first screen of the UEFI menu ($above entries above it)"; fi
if [ -s "$ISOX/osint-easy.cfg" ] && [ -s "$ISOX/osint-pick-disk.sh" ]; then
	leak="$(grep -E '^\s*d-i\s+(passwd/(user|root)-password|passwd/user-password-crypted|partman-crypto/passphrase|partman-lvm/confirm\s)' "$ISOX/osint-easy.cfg" || true)"
	if [ -z "$leak" ]; then r PASS install.preseed "no password / passphrase / LVM-erase answer preseeded"
	else r FAIL install.preseed "preseed answers a question the user must answer: $leak"; fi
else r FAIL install.preseed "/preseed/osint-easy.cfg or osint-pick-disk.sh missing on ISO"; fi

for f in isolinux-splash.png grub-splash.png grub-theme.txt; do
	[ "$ISO_ARCH$f" != arm64isolinux-splash.png ] || continue
	if [ -s "$ISOX/$f" ]; then r PASS "branding.boot.$f" "present on ISO ($(stat -c %s "$ISOX/$f") bytes)"
	else r FAIL "branding.boot.$f" "missing on ISO"; fi
done
# Name of the medium (volume id: os/build.sh, .disk/info: hook 0980) and the word mark of the installer, which has
# Kali's under the names logo_debian*.
vol="$(xorriso -indev "$ISO" -pvd_info 2>/dev/null | sed -nE 's/^Volume Id *: *//p')"
if [[ "$vol" == OSINT_OS_* ]]; then r PASS branding.volume "volume id $vol"; else r FAIL branding.volume "volume id ${vol:-unknown}"; fi
info="$(head -c 300 "$ISOX/disk-info" 2>/dev/null)"
if [[ "$info" == "OSINT OS "* ]]; then r PASS branding.disk_info "$info"; else r FAIL branding.disk_info "${info:-/.disk/info missing}"; fi
if [ ! -s "$ISOX/gtk-initrd.gz" ]; then r FAIL branding.installer "/install/gtk/initrd.gz missing"
elif ! command -v cpio >/dev/null; then r WARN branding.installer "not checked: no cpio here"
else
	mkdir -p "$ISOX/installer"
	(cd "$ISOX/installer" && gzip -dc ../gtk-initrd.gz | cpio -idm --quiet --no-absolute-filenames '*usr/share/graphics/logo_*' 2>/dev/null)
	bad="" n=0
	for f in "$ISOX"/installer/usr/share/graphics/logo_*.png; do
		[ -f "$f" ] || continue
		n=$((n + 1))
		cmp -s "$f" "$REPO/os/overlay/includes.installer/usr/share/graphics/logo_installer.png" \
			|| cmp -s "$f" "$REPO/os/overlay/includes.installer/usr/share/graphics/logo_installer_dark.png" || bad+=" $(basename "$f")"
	done
	if [ "$n" -ge 2 ] && [ -z "$bad" ]; then r PASS branding.installer "$n logo files of the installer, all ours"
	else r FAIL branding.installer "$n logo files, not ours:${bad:- none}"; fi
fi

# ---- squashfs --------------------------------------------------------------------------------
SQ="$WORK/filesystem.squashfs"
xorriso -osirrox on -indev "$ISO" -extract /live/filesystem.squashfs "$SQ" >/dev/null 2>&1 || die "no /live/filesystem.squashfs"
unsquashfs -lln -no-progress "$SQ" 2>/dev/null | sed 's#squashfs-root##' >"$OUT/listing.txt"
L="$OUT/listing.txt"
R="$WORK/root"
unsquashfs -q -no-progress -d "$R" "$SQ" etc usr/lib/os-release usr/share/osint-os usr/lib/osint-os usr/local \
	opt/osint-os/venv/bin opt/osint-os/venv/pyvenv.cfg >/dev/null 2>&1
[ -d "$R/etc" ] || die "could not extract /etc from squashfs"
# name field: last column, or the one before "->" for symlinks
exists() { awk -v p="$1" '(($1 ~ /^l/) ? $(NF-2) : $NF) == p {f=1} END{exit !f}' "$L"; }
entry() { awk -v p="$1" '(($1 ~ /^l/) ? $(NF-2) : $NF) == p {print; exit}' "$L"; }

# Build leftovers (HARDENING #28)
leftovers=""
for f in "$R"/etc/apt/apt.conf.d/*; do
	case "$(basename "$f")" in *[Pp]roxy*) leftovers+=" ${f#"$R"}" ;; esac
done
hits="$(grep -rIlE '^[^#/]*Acquire::[a-z]+::Proxy|127\.0\.0\.1:3142' "$R/etc/apt" 2>/dev/null)"
[ -z "$hits" ] || leftovers+=" $(sed "s#$R##g" <<<"$hits" | tr '\n' ' ')"
for f in etc/environment etc/profile etc/bash.bashrc etc/pip.conf etc/wgetrc etc/curlrc etc/xdg/pip/pip.conf; do
	[ -f "$R/$f" ] && grep -qiE '^[^#]*\b(https?|ftp|all|no)_proxy\s*=' "$R/$f" && leftovers+=" /$f"
done
for f in "$R"/etc/profile.d/*; do
	[ -f "$f" ] && grep -qiE '^[^#]*\b(https?|all)_proxy=' "$f" && leftovers+=" ${f#"$R"}"
done
if [ -z "$leftovers" ]; then r PASS build.no_proxy "no apt proxy conf, Acquire::*::Proxy, 127.0.0.1:3142 or *_proxy= in /etc"
else r FAIL build.no_proxy "leftovers:$leftovers"; fi
extra_ca="$(find "$R/usr/local/share/ca-certificates" -type f 2>/dev/null | sed "s#$R##")"
if [ -z "$extra_ca" ]; then r PASS build.no_local_ca "/usr/local/share/ca-certificates empty"
else r FAIL build.no_local_ca "$(tr '\n' ' ' <<<"$extra_ca")"; fi
BUNDLE="$R/etc/ssl/certs/ca-certificates.crt"
ca_hit=""
grep -qi 'agent-proxy' "$BUNDLE" 2>/dev/null && ca_hit+=" 'agent-proxy' text in ca-certificates.crt"
[ -n "$(find "$R/etc/ssl/certs" -maxdepth 1 \( -iname '*agent*' -o -iname '*proxy*' -o -iname '*ccr*' \) -print -quit)" ] && ca_hit+=" proxy-named file in /etc/ssl/certs"
PROXY_CA=/root/.ccr/agent-proxy-ca.crt
if [ -r "$PROXY_CA" ]; then
	body="$(sed -n '/BEGIN CERT/,/END CERT/p' "$PROXY_CA" | grep -v -- '-----' | tr -d '\n\r')"
	bundle_flat="$(grep -v -- '-----' "$BUNDLE" 2>/dev/null | tr -d '\n\r')"
	[ -n "$body" ] && grep -qF "${body:0:200}" <<<"$bundle_flat" && ca_hit+=" build proxy CA certificate body present in ca-certificates.crt"
	subj="$(openssl x509 -in "$PROXY_CA" -noout -subject -nameopt RFC2253 2>/dev/null | sed 's/^subject=//')"
	cn="$(sed -n 's/.*CN=\([^,]*\).*/\1/p' <<<"$subj")"
	[ -n "$cn" ] && grep -rqF "$cn" "$R/etc/ssl" 2>/dev/null && ca_hit+=" CA subject '$cn' found under /etc/ssl"
	src="body+subject of $PROXY_CA"
else src="text match only ($PROXY_CA unreadable)"; fi
if [ -z "$ca_hit" ]; then r PASS build.no_proxy_ca "build proxy CA absent from /etc/ssl ($src; $(grep -c 'BEGIN CERT' "$BUNDLE" 2>/dev/null) certs in bundle)"
else r FAIL build.no_proxy_ca "$ca_hit"; fi

# APT sources (HARDENING #27)
cat "$R/etc/apt/sources.list" "$R"/etc/apt/sources.list.d/*.list "$R"/etc/apt/sources.list.d/*.sources 2>/dev/null >"$OUT/sources.list"
active="$(grep -hvE '^\s*(#|$)' "$OUT/sources.list")"
if grep -qE '^deb (\[[^]]*\] )?https://kali\.download/kali kali-rolling' <<<"$active"; then
	r PASS apt.sources_kali "$(grep -E 'https://kali\.download/kali' <<<"$active" | head -1)"
else r FAIL apt.sources_kali "no 'deb https://kali.download/kali kali-rolling' line (https://http.kali.org fails TLS verification)"; fi
plain="$(grep -E '^(deb|deb-src)( \[[^]]*\])? http://' <<<"$active")"
if [ -z "$plain" ]; then r PASS apt.sources_https "no plain-http sources"; else r FAIL apt.sources_https "$plain"; fi
trusted="$(grep -E 'trusted=yes' <<<"$active")"
if [ -z "$trusted" ]; then r PASS apt.sources_signed "no [trusted=yes] sources"
else r WARN apt.sources_signed "unsigned source(s): $trusted"; fi

keys="$(find "$R/etc/apt/trusted.gpg.d" "$R/etc/apt/trusted.gpg" ! -type d -printf '%f ' 2>/dev/null)"
if [ "$keys" = "kali-archive-keyring.gpg " ]; then r PASS apt.keys "only Kali's archive key"
else r FAIL apt.keys "trusted.gpg.d: ${keys:-empty}"; fi

# sudoers (HARDENING #13/#16/#17): sudo ignores sudoers.d names containing '.' or ending in '~'
: >"$OUT/sudoers-active.txt"
nopw_bad=""
for f in "$R/etc/sudoers" "$R"/etc/sudoers.d/*; do
	[ -f "$f" ] || continue
	b="$(basename "$f")"
	if [ "$f" != "$R/etc/sudoers" ]; then case "$b" in *.*|*~) echo "# ignored by sudo: /etc/sudoers.d/$b" >>"$OUT/sudoers-active.txt"; continue ;; esac; fi
	{ echo "## ${f#"$R"} $(entry "${f#"$R"}" | awk '{print $1, $2}')"; grep -vE '^\s*(#|$)' "$f"; } >>"$OUT/sudoers-active.txt"
	if [ -n "$(grep -vE '^\s*#' "$f" | grep 'NOPASSWD')" ]; then
		case "$b" in
			osint-net|osint-ai|osint-tools|osint-clipboard)
				if cmp -s "$f" "$REPO/os/overlay/includes.chroot/etc/sudoers.d/$b"; then :; else nopw_bad+=" /etc/sudoers.d/$b(differs from overlay)"; fi ;;
			*) nopw_bad+=" ${f#"$R"}" ;;
		esac
	fi
	m="$(entry "${f#"$R"}" | awk '{print $1, $2}')"
	case "$m" in "-r--r----- 0/0") ;; *) nopw_bad+=" ${f#"$R"}(mode/owner '$m', want -r--r----- 0/0)" ;; esac
done
if [ -z "$nopw_bad" ]; then r PASS sudo.nopasswd "NOPASSWD only in the documented osint-net/osint-ai/osint-tools/osint-clipboard rules (byte-identical to os/overlay), all 0440 root (sudoers-active.txt)"
else r FAIL sudo.nopasswd "$nopw_bad"; fi
if [ -f "$R/etc/sudoers.d/kali-grant-root" ]; then r FAIL sudo.kali_grant_root "/etc/sudoers.d/kali-grant-root active"
else r PASS sudo.kali_grant_root "kali-grant-root not active ($(find "$R/etc/sudoers.d" -maxdepth 1 -name "*.osint-disabled" | wc -l) diverted *.osint-disabled)"; fi
if [ -f "$R/etc/sudoers.d/osint-ai" ]; then r PASS sudo.osint_ai "/etc/sudoers.d/osint-ai present"
else app FAIL sudo.osint_ai "/etc/sudoers.d/osint-ai missing"; fi
r INFO sudo.live "/etc/sudoers.d/live is generated at boot by live-config (checked by the boot self-test auth.sudoers_live)"

# systemd enablement
grep -E '\.wants/[^ ]+ -> ' "$L" | awk '{print $(NF-2), $(NF-1), $NF}' >"$OUT/wants.txt"
grep -E ' -> /dev/null$' "$L" | awk '{print $(NF-2)}' >"$OUT/masked.txt"
sshw="$(grep -E '^/etc/systemd/system/[^ ]*\.wants/(ssh|sshd|openssh)[^ /]*\.(service|socket) ' "$OUT/wants.txt")"
if [ -z "$sshw" ]; then r PASS service.sshd_not_enabled "no ssh/sshd unit in any /etc/systemd/system/*.wants (wants.txt)"
else r FAIL service.sshd_not_enabled "$sshw"; fi
for u in ssh.service ssh.socket sshd.service xrdp.service xrdp-sesman.service avahi-daemon.service avahi-daemon.socket \
	cups.service cups.socket cups.path cups-browsed.service bluetooth.service ModemManager.service rpcbind.service \
	rpcbind.socket systemd-coredump.socket; do
	grep -qx "/etc/systemd/system/$u" "$OUT/masked.txt" || masked_missing+=" $u"
done
if [ -z "${masked_missing:-}" ]; then r PASS service.masked "all HARDENING #21 units -> /dev/null (masked.txt)"
else r FAIL service.masked "not masked:$masked_missing"; fi
for u in nftables.service osint-selftest.service apparmor.service; do
	w="$(grep -E "^/etc/systemd/system/[^ ]+\.wants/$u " "$OUT/wants.txt" | head -1)"
	if [ -n "$w" ]; then r PASS "service.enabled.$u" "$w"; else r FAIL "service.enabled.$u" "no .wants link"; fi
done
torw="$(grep -E '^/etc/systemd/system/[^ ]+\.wants/tor(@[^ ]*)?\.service ' "$OUT/wants.txt")"
if [ -z "$torw" ]; then r PASS service.tor_not_enabled "tor not started at boot (HARDENING #21)"; else r FAIL service.tor_not_enabled "$torw"; fi
other_net="$(grep -E '^/etc/systemd/system/[^ ]+\.wants/(exim4|postfix|apache2|nginx|lighttpd|smbd|nmbd|vsftpd|xinetd|inetd|rsync|snmpd|redis-server|postgresql|mariadb|mysql|docker|containerd|cockpit)[^ ]*\.(service|socket) ' "$OUT/wants.txt")"
if [ -z "$other_net" ]; then r PASS service.no_network_daemons "no MTA/web/db/file-sharing daemons enabled"
else r FAIL service.no_network_daemons "$(tr '\n' ';' <<<"$other_net")"; fi

# SysV rc start links (systemd-sysv-generator may still start these): network daemons -> WARN;
# the boot self-test's net.listeners check is the runtime authority.
grep -E '^l.* /etc/rc[2-5S]\.d/S[0-9]+[^ ]* -> ' "$L" | awk '{print $(NF-2), $NF}' >"$OUT/sysv-start-links.txt"
sysv_net="$(awk '{n=$1; sub(/.*\/S[0-9]+/,"",n); print n}' "$OUT/sysv-start-links.txt" | sort -u \
	| grep -xE 'exim4|postfix|apache2|nginx|lighttpd|smbd|nmbd|samba|vsftpd|xinetd|inetd|openbsd-inetd|rsync|saned|snmpd|ssh|redis-server|postgresql|mariadb|mysql|docker|cups|avahi-daemon|rpcbind|nfs-common|xrdp|tor' | tr '\n' ' ')"
if [ -z "$sysv_net" ]; then r PASS service.sysv_network_daemons "no network daemons in /etc/rc?.d start links (sysv-start-links.txt)"
else r WARN service.sysv_network_daemons "SysV start links for: ${sysv_net}— check runtime listeners (self-test net.listeners)"; fi

# setuid / setgid vs baseline
BASE="$HERE/expectations/setuid-baseline.txt"
gname() { awk -F: -v g="$1" '$3==g {print $1; f=1; exit} END{if(!f) print g}' "$R/etc/group"; }
uname_() { awk -F: -v u="$1" '$3==u {print $1; f=1; exit} END{if(!f) print u}' "$R/etc/passwd"; }
oct() { # symbolic perms -> octal (incl. s/S/t/T)
	python3 -I -c '
import sys
s=sys.argv[1][1:]
v=0
for i,(c,b) in enumerate(zip(s,[0o400,0o200,0o100,0o40,0o20,0o10,0o4,0o2,0o1])):
    if c in "rwx": v|=b
    if c in "sS" and i==2: v|=0o4000|(b if c=="s" else 0)
    if c in "sS" and i==5: v|=0o2000|(b if c=="s" else 0)
    if c in "tT" and i==8: v|=0o1000|(b if c=="t" else 0)
print(oct(v)[2:])' "$1"; }
: >"$OUT/setuid.txt"
unexpected="" mismatch=""
while read -r perms owner path; do
	u="${owner%/*}" g="${owner#*/}"
	mode="$(oct "$perms")" own="$(uname_ "$u"):$(gname "$g")"
	bl="$(awk -v p="$path" '$1==p {print $2, $3; exit}' "$BASE")"
	if [ -z "$bl" ]; then st=UNEXPECTED; unexpected+=" $path($mode $own)"
	elif [ "$bl" != "$mode $own" ]; then st="MISMATCH(baseline $bl)"; mismatch+=" $path($mode $own != $bl)"
	else st=baseline; fi
	printf '%s %s %s %s\n' "$path" "$mode" "$own" "$st" >>"$OUT/setuid.txt"
done < <(awk '$1 ~ /^-..[sS]|^-.....[sS]/ {print $1, $2, $NF}' "$L")
nsu=$(wc -l <"$OUT/setuid.txt")
if [ -z "$unexpected$mismatch" ]; then r PASS fs.setuid "$nsu set[ug]id files, all in expectations/setuid-baseline.txt (setuid.txt)"
else r FAIL fs.setuid "$nsu set[ug]id files; unexpected:${unexpected:- none}; mismatched:${mismatch:- none}"; fi
missing_bl="$(awk '!/^#/ && NF>=3 {print $1}' "$BASE" | while read -r p; do grep -q "^$p " "$OUT/setuid.txt" || echo "$p"; done | tr '\n' ' ')"
[ -z "$missing_bl" ] || r INFO fs.setuid_baseline_absent "baseline entries not set[ug]id in this image: $missing_bl"

# world-writable (not symlinks): allowed = sticky tmp dirs, /dev nodes in the static /dev
awk '$1 !~ /^l/ && substr($1,9,1)=="w" {print $1, $2, $NF}' "$L" >"$OUT/world-writable.txt"
ww_bad="$(awk '
	$1 ~ /^d/ && substr($1,10,1) ~ /[tT]/ && ($3=="/tmp" || $3=="/var/tmp" || $3=="/run/lock" || $3=="/dev/shm" || $3=="/var/lock") {next}
	$1 ~ /^[cb]/ && $3 ~ /^\/dev\// {next}
	{print $3"("$1")"}' "$OUT/world-writable.txt" | tr '\n' ' ')"
nww=$(wc -l <"$OUT/world-writable.txt")
if [ -z "$ww_bad" ]; then r PASS fs.world_writable "$nww world-writable entries, all sticky tmp dirs or /dev nodes (world-writable.txt)"
else r FAIL fs.world_writable "unexpected: $ww_bad"; fi

# Hardening overlay present
for p in /usr/lib/osint-os/selftest/run-all /usr/lib/osint-os/osint-net /usr/lib/osint-os/osint-clipboard /etc/nftables.conf \
	/etc/sysctl.d/90-osint-hardening.conf /etc/modprobe.d/osint-blacklist.conf /etc/systemd/system/osint-selftest.service \
	/etc/firefox-esr/policies/policies.json; do
	e="$(entry "$p")"
	if [ -n "$e" ]; then r PASS "overlay.$(basename "$p")" "$(awk '{print $1, $2}' <<<"$e") $p"
	else r FAIL "overlay.$(basename "$p")" "$p missing"; fi
done

# Branding (role 14)
for p in /usr/share/osint-os/branding/wallpaper.png /usr/share/osint-os/branding/logo.svg /usr/share/osint-os/branding/icon-studio.svg \
	/usr/share/applications/osint-studio.desktop; do
	if exists "$p"; then r PASS "branding.$(basename "$p")" "$(entry "$p" | awk '{print $1, $3}') $p"
	else r FAIL "branding.$(basename "$p")" "$p missing"; fi
done
# HARDENING #73: name and version, and no picture of the list in the overlay
want="$(cat "$REPO/VERSION")"
pn="$(sed -n 's/^PRETTY_NAME=//p' "$R/etc/os-release" 2>/dev/null)"
if [ "$pn" = "\"OSINT OS $want\"" ] && grep -qx 'ID=osint-os' "$R/etc/os-release" && grep -qx 'ID_LIKE="kali debian"' "$R/etc/os-release"; then
	r PASS branding.os_release "PRETTY_NAME=$pn, like Kali and Debian"
else r FAIL branding.os_release "PRETTY_NAME=${pn:-missing}, expected OSINT OS $want"; fi
hits="$(grep -lsE 'Kali GNU/Linux' "$R"/etc/{issue,issue.net,motd} | sed "s#$R##" | tr '\n' ' ')"
if [ -z "$hits" ] && [ -s "$R/etc/issue" ]; then r PASS branding.texts "login texts: $(head -n 1 "$R/etc/issue")"
else r FAIL branding.texts "Kali as the name of the system in ${hits:-(no /etc/issue)}"; fi
if left="$(python3 -I "$HERE/checks/check-pictures.py" "$REPO/os/overlay/includes.chroot/etc/dpkg/dpkg.cfg.d/osint-brand" "$L")"; then
	r PASS branding.pictures "$left"
else r FAIL branding.pictures "${left:-the check did not run}"; fi
if grep -qx 'Theme=osint-os' "$R/etc/plymouth/plymouthd.conf" 2>/dev/null && exists /usr/share/plymouth/themes/osint-os/logo.png \
	&& exists /boot/grub/themes/osint-os/background.png && cmp -s "$R/etc/default/grub.d/osint-theme.cfg" "$REPO/os/overlay/includes.chroot/etc/default/grub.d/osint-theme.cfg"; then
	r PASS branding.boot_theme "Plymouth and GRUB of installed systems use our themes"
else r FAIL branding.boot_theme "Plymouth or GRUB theme of installed systems is not ours"; fi

# Application payload (roles 5/9/11/12)
if exists /opt/osint-os/venv/bin/python; then r PASS app.venv "$(entry /opt/osint-os/venv/bin/python | awk '{print $1, $(NF-2), $(NF-1), $NF}')"
else app FAIL app.venv "/opt/osint-os/venv/bin/python missing"; fi
if [ -f "$R/usr/local/bin/osint" ]; then
	m="$(entry /usr/local/bin/osint | awk '{print $1, $2}')"
	if [ "$m" = "-rwxr-xr-x 0/0" ]; then r PASS app.osint_wrapper "/usr/local/bin/osint $m"; else r FAIL app.osint_wrapper "/usr/local/bin/osint mode/owner $m"; fi
else app FAIL app.osint_wrapper "/usr/local/bin/osint missing"; fi
CAT="$R/usr/share/osint-os/catalog/catalog.json"
if [ -f "$CAT" ]; then
	if res="$(python3 -I -c '
import json,sys
p=sys.argv[1]
with open(p,"rb") as f: d=f.read(64*1024*1024)
j=json.loads(d)
items=j.get("items") if isinstance(j,dict) else None
if not isinstance(items,list) or not items: sys.exit("no non-empty \"items\" list (docs/contracts/catalog.md)")
print(f"{len(d)} bytes, {len(items)} items")' "$CAT" 2>&1)"; then r PASS app.catalog "/usr/share/osint-os/catalog/catalog.json valid JSON, $res"
	else r FAIL app.catalog "catalog.json does not parse: $(tail -1 <<<"$res")"; fi
else app FAIL app.catalog "/usr/share/osint-os/catalog/catalog.json missing"; fi
if grep -q '^osint-ai:' "$R/etc/passwd"; then
	sh="$(awk -F: '$1=="osint-ai"{print $7}' "$R/etc/passwd")"
	case "$sh" in */nologin|/bin/false) r PASS app.osint_ai_user "osint-ai exists, shell $sh" ;; *) r FAIL app.osint_ai_user "osint-ai login shell $sh" ;; esac
else app FAIL app.osint_ai_user "user osint-ai missing"; fi
for p in /usr/local/bin/osint-mcp /usr/local/bin/osint-studio /etc/osint-os/tools.lock.json /etc/osint-os/policy.toml \
	/etc/osint-os/osint.toml /usr/share/osint-os/LICENSES /etc/xdg/autostart/osint-studio.desktop /etc/xdg/autostart/osint-firstboot.desktop; do
	if exists "$p"; then r PASS "layout.$(basename "$p")" "$(entry "$p" | awk '{print $1, $2}') $p (docs/contracts/image-layout.md)"
	else app FAIL "layout.$(basename "$p")" "$p missing (docs/contracts/image-layout.md)"; fi
done
if exists /opt/osint-os-payload; then r FAIL app.payload_removed "/opt/osint-os-payload still in the image"
else r PASS app.payload_removed "/opt/osint-os-payload not in the image"; fi

# Packages of note (informational: what pulls setuid/daemons)
xorriso -osirrox on -indev "$ISO" -extract /live/filesystem.packages "$OUT/filesystem.packages" >/dev/null 2>&1
if [ -s "$OUT/filesystem.packages" ]; then
	npk=$(wc -l <"$OUT/filesystem.packages")
	notable="$(awk '{print $1}' "$OUT/filesystem.packages" | grep -xE 'exim4.*|openssh-server|nfs-common|ntfs-3g|rpcbind|xrdp|cups|apache2|nginx|tor|docker.*|telnetd|rsh-server' | tr '\n' ' ')"
	r INFO packages.count "$npk packages; notable: ${notable:-none}"
	# Everything that removed-packages.txt leaves out (the self-test only knows its "forbid" lines).
	back="$(grep -xFf <(sed -nE 's/^(forbid|image) //p' "$REPO/os/overlay/includes.chroot/usr/lib/osint-os/removed-packages.txt") \
		<(awk '{sub(/:.*/, "", $1); print $1}' "$OUT/filesystem.packages") | tr '\n' ' ')"
	if [ -z "$back" ]; then r PASS packages.removed "no package of removed-packages.txt in the image"
	else r FAIL packages.removed "in the image: $back"; fi
	miss=""
	for l in eng kor jpn chi-sim chi-tra rus ukr ara; do grep -q "^tesseract-ocr-${l}[[:space:]]" "$OUT/filesystem.packages" || miss+=" $l"; done
	if [ -z "$miss" ]; then r PASS packages.ocr "text recognition: eng kor jpn chi-sim chi-tra rus ukr ara"
	else r FAIL packages.ocr "text recognition packs missing:$miss"; fi
else r FAIL packages.count "no /live/filesystem.packages on the ISO"
fi
# The installer removes the packages of this list from the new system.
xorriso -osirrox on -indev "$ISO" -extract /live/filesystem.packages-remove "$OUT/filesystem.packages-remove" >/dev/null 2>&1
if [ -s "$OUT/filesystem.packages-remove" ]; then
	r FAIL packages.installer_keeps "an installation would remove: $(tr '\n' ' ' <"$OUT/filesystem.packages-remove")"
else r PASS packages.installer_keeps "an installation removes no package of the live system"; fi

echo "STATIC-CHECK: $([ "$NFAIL" -eq 0 ] && echo PASS || echo FAIL) (fail=$NFAIL)"
[ "$NFAIL" -eq 0 ]
