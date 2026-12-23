#!/bin/bash
# OSINT OS (role 9): bring an INSTALLED system from one release to the next without a new ISO.
# Built by installer/build-update.sh; run from the unpacked bundle:
#
#   sudo bash osint-os-update-<version>/apply.sh          (add --check to change nothing)
#
# Changes: the osint_os wheel in /opt/osint-os/venv, the APT packages in packages.txt (from the
# configured, signed Kali archive) and the system files under rootfs/. Never touched: ~/cases,
# settings, API keys, network mode, disk encryption, user accounts.
#
# Fails closed: anything unexpected stops it before the first change; an error after that puts
# the previous version back. It does not upgrade other packages (that is `osint update`).
#
# Trust: MANIFEST.sha256 only proves that the bundle is complete. The bundle is NOT signed: compare
# the SHA-256 of the downloaded archive with the published one before running it as root.
set -Eeuo pipefail
shopt -s inherit_errexit
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C DEBIAN_FRONTEND=noninteractive PIP_CONFIG_FILE=/dev/null \
	PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1 PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PIP_INDEX_URL PIP_EXTRA_INDEX_URL PIP_FIND_LINKS || true

readonly VENV=/opt/osint-os/venv
readonly SHARE=/usr/share/osint-os
readonly INSTALL_TOOL=/usr/lib/osint-os/install-tool
readonly BACKUP=/var/lib/osint-os/update-backup

die() { printf 'osint-os-update: %s\n' "$*" >&2; exit 2; }
say() { printf '\n== %s\n' "$*"; }

CHECK=0
case "${1:-}" in "") ;; --check) CHECK=1 ;; *) die "usage: apply.sh [--check]" ;; esac
[ "$(id -u)" -eq 0 ] || die "run it with sudo"
cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"

# ---- 1. checks (nothing is changed) -----------------------------------------------------------
say "checking the bundle and this system"
[ -s MANIFEST.sha256 ] || die "MANIFEST.sha256 missing"
sha256sum --quiet --strict -c MANIFEST.sha256 || die "the bundle is damaged; download it again"
unlisted="$(comm -13 <(sed -E 's/^[0-9a-f]{64}  //' MANIFEST.sha256 | sort) \
	<(find . -type f ! -name MANIFEST.sha256 | sort))"
[ -z "$unlisted" ] || die "files not in the manifest: $unlisted"
[ -z "$(find . ! -type f ! -type d -print -quit)" ] || die "unexpected links or devices in the bundle"
bi() { sed -n "s/^$1=//p" BUILDINFO | head -n 1; }      # data, never sourced
new="$(bi app_version)" from="$(bi update_from)" wheel="$(bi app_wheel)"
[[ "$new" =~ ^[0-9]+(\.[0-9]+){2}$ && "$from" =~ ^[0-9]+(\.[0-9]+){2}$ ]] || die "bad versions in BUILDINFO"
[[ "$wheel" =~ ^osint_os-[0-9.]+-py3-none-any\.whl$ && -f "$wheel" ]] || die "bad app_wheel in BUILDINFO"
mapfile -t packages < packages.txt
for p in "${packages[@]}"; do [[ "$p" =~ ^[a-z0-9][a-z0-9.+-]+$ ]] || die "bad package name"; done

[ -x "$VENV/bin/python" ] && [ -x "$INSTALL_TOOL" ] || die "this is not an OSINT OS system"
if [ -e /run/live/medium ] || grep -qw 'boot=live' /proc/cmdline; then
	die "this is a live session: changes vanish at shutdown. Install OSINT OS first, or use the new ISO"
fi
version() { "$VENV/bin/python" -I -c 'import osint_os; print(osint_os.__version__)'; }
cur="$(version)" || die "the installed app does not start"
[ "$cur" != "$new" ] || { echo "OSINT OS $new is already installed; nothing to do"; exit 0; }
[ "$cur" = "$from" ] || die "this bundle updates $from, but $cur is installed"
cmp -s osint-os.lock "$SHARE/locks/osint-os.txt" \
	|| die "the installed libraries differ from the ones $new was built for; use the new ISO"
"$INSTALL_TOOL" --verify >/dev/null || die "the installed app was modified (see: osint tools verify); not updating"
command -v pgrep >/dev/null || die "pgrep missing (package procps)"
if pgrep -f 'osint_os\.(studio|cli)' >/dev/null; then
	die "close OSINT Studio and running osint commands first, then run this again"
fi
[ "$(df --output=avail -k /opt | tail -n 1)" -gt 1048576 ] || die "less than 1 GB free on the system disk"
echo "OSINT OS $cur can be updated to $new"
if [ "$CHECK" -eq 1 ]; then exit 0; fi

# ---- 2. packages (signed by the Kali archive key, checked by apt) ------------------------------
say "installing packages from Kali: ${packages[*]}"
apt-get -o APT::Update::Error-Mode=any update -q || die "the Kali package lists could not be refreshed (offline? in tor-strict mode switch to direct first)"
apt-get install -y -q --no-install-recommends --no-remove "${packages[@]}" \
	|| die "package installation failed; the app is unchanged"

# ---- 3. app and system files, with rollback ------------------------------------------------------
say "installing OSINT OS $new"
rm -rf -- "$BACKUP"
install -d -m 0700 "$BACKUP" "$BACKUP/files"
mapfile -t files < <(cd rootfs && find . -type f -printf '%P\n' | sort)
files+=("${SHARE#/}/BUILDINFO" "var/lib/osint-os/manifests/osint-os-venv.sha256")
for f in "${files[@]}"; do
	[ ! -e "/$f" ] || (cd / && cp -a --parents -- "$f" "$BACKUP/files/")
done
cp -a -- "$VENV" "$BACKUP/venv"

rollback() {
	local f
	trap - ERR INT TERM HUP
	set +e
	echo "osint-os-update: FAILED, putting $cur back" >&2
	rm -rf -- "$VENV"
	mv -- "$BACKUP/venv" "$VENV"
	for f in "${files[@]}"; do
		if [ -e "$BACKUP/files/$f" ]; then cp -a -- "$BACKUP/files/$f" "/$f"; else rm -f -- "/$f"; fi
	done
	if [ "$(version)" = "$cur" ] && "$INSTALL_TOOL" --verify >/dev/null; then
		echo "osint-os-update: $cur is back and intact" >&2
	else
		echo "osint-os-update: could not restore $cur completely; backup: $BACKUP" >&2
	fi
	exit 1
}
trap rollback ERR INT TERM HUP

printf 'osint-os==%s --hash=sha256:%s\n' "$new" "$(sha256sum "$wheel" | cut -d' ' -f1)" > "$BACKUP/app.req"
find "$VENV"/lib/python3*/site-packages/osint_os -type d -name __pycache__ -prune -exec rm -rf {} +
"$VENV/bin/python" -I -m pip install -q --no-index --find-links . --require-hashes --only-binary :all: \
	--no-deps --no-compile -r "$BACKUP/app.req"
"$VENV/bin/python" -I -m pip check >/dev/null
"$VENV/bin/python" -I -m compileall -q -f --invalidation-mode checked-hash \
	"$VENV"/lib/python3*/site-packages/osint_os >/dev/null
kept=()
while read -r mode old path; do
	# /etc belongs to the owner of the machine: replace only a file that is still the shipped one
	if [[ "$path" == etc/* && -e "/$path" && "$(sha256sum "/$path" | cut -d' ' -f1)" != "$old" ]]; then
		cmp -s "rootfs/$path" "/$path" || kept+=("/$path")
		continue
	fi
	[ ! -e "/$path" ] || mode="$(stat -c %a "/$path")"      # the image build may have set another mode
	install -D -m "$mode" -o root -g root "rootfs/$path" "/$path"
done < rootfs.list
{ cat BUILDINFO; grep -E '^(python|preinstalled_tools)=' "$BACKUP/files/${SHARE#/}/BUILDINFO"; } > "$BACKUP/BUILDINFO"
install -m 0644 -o root -g root "$BACKUP/BUILDINFO" "$SHARE/BUILDINFO"
chown -R root:root "$VENV"
chmod -R u+rwX,go+rX,go-w "$VENV"
env -u SUDO_UID "$INSTALL_TOOL" --seal-app

# ---- 4. verify --------------------------------------------------------------------------------
[ "$(/usr/local/bin/osint --version)" = "osint-os $new" ]
"$INSTALL_TOOL" --verify >/dev/null
trap - ERR INT TERM HUP
rm -rf -- "$BACKUP"
if [ -d /sys/kernel/security/apparmor ]; then
	systemctl reload apparmor || echo "note: AppArmor profiles are reloaded at the next start"
fi
say "OSINT OS $new is installed"
[ "${#kept[@]}" -eq 0 ] || printf 'kept your own version of: %s\n' "${kept[@]}"
echo "Restart the computer once so that every part uses the new version."
