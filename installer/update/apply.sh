#!/bin/bash
# OSINT OS (role 9): bring an INSTALLED system from one release to the next without a new ISO.
# Built by installer/build-update.sh. Run it only with the command in docs/INSTALL.md ("Update an
# installed system"): that copies the bundle to a root-only directory, compares the published
# SHA-256 there and starts this script from there. (--check changes nothing.)
#
# Changes, in this order:
#   1. new packages (packages.txt): from the bundle (debs/, pinned when it was built, no network), others from
#      the configured, signed Kali archive
#   2. system files (rootfs.list), the osint_os wheel, the release's own steps
#      (migrate.sh; see installer/update/migrations/README), and out of the external tools the Python
#      packages that their new hash lock no longer has. New tools (new-tools.txt) come with their wheels, and so do
#      the Python libraries of the app that changed (libraries.req; libraries.gone: those that go)
#   3. packages that the release dropped: only names in the reviewed remove.txt, simulated first. "unused" ones
#      stay where the owner of the machine installed them, or something that uses them; the self-test finds in
#      /var/lib/osint-os/kept-packages which ones and why
# Never touched: ~/cases, settings, API keys, network mode, disk encryption, user accounts.
# Files under /etc that the owner of the machine changed are kept and reported.
#
# Fails closed: anything unexpected stops it before the first change. An error or a signal in 1 or 2 puts the
# previous version back; after a power cut the next run does. The way back is an EXIT trap, never an ERR trap
# with "set -E": that also runs inside $(...), and the main script then goes on without its backup. The
# backup stays until everything is back and on the disk. installer/ci/tests/test_update.py breaks every
# command here in turn. Step 3 starts when the new version is complete and
# verified; if it fails, running the bundle again finishes it. Libraries that apt had to upgrade
# for a new package stay upgraded. It does not upgrade anything else (that is `osint update`).
# Every file is replaced by renaming (put): a power cut leaves the old one or the new one, never an empty firewall file.
#
# Trust: MANIFEST.sha256 only proves that the bundle is complete. Its origin is proven by the build
# attestation (docs/INSTALL.md, sections 1 and 5), its transport by the published SHA-256.
set -euo pipefail
shopt -s inherit_errexit
umask 022
KO=0
if [ "${TERM:-}" != linux ]; then case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in ko*) KO=1 ;; esac; fi      # a text console has no Hangul
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C DEBIAN_FRONTEND=noninteractive PIP_CONFIG_FILE=/dev/null \
	PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1 PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PIP_INDEX_URL PIP_EXTRA_INDEX_URL PIP_FIND_LINKS || true

readonly VENV=/opt/osint-os/venv
readonly TOOLS=/opt/osint-os/tools
readonly SHARE=/usr/share/osint-os
readonly INSTALL_TOOL=/usr/lib/osint-os/install-tool
readonly NET_LIB=/usr/lib/osint-os/net-lib.sh
readonly BRAND=/usr/lib/osint-os/brand
readonly MANIFESTS=/var/lib/osint-os/manifests
readonly BACKUP=/var/lib/osint-os/update-backup
readonly KEPT=/var/lib/osint-os/kept-packages
readonly SUDOERS_SUMS=/usr/lib/osint-os/selftest/sudoers.sha256

die() { printf 'osint-os-update: %s\n' "$*" >&2; exit 2; }
say() { printf '\n== %s\n' "$*"; }
# L <English> <Korean>: what the owner of the machine has to know before and after, in the language of the desktop
L() { if [ "$KO" -eq 1 ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
list() { [ "$#" -lt 2 ] || { printf '%s\n' "$1"; shift; printf '  %s\n' "$@"; }; }

CHECK=0
case "${1:-}" in "") ;; --check) CHECK=1 ;; *) die "usage: apply.sh [--check]" ;; esac
[ "$(id -u)" -eq 0 ] || die "run it with the command in docs/INSTALL.md (sudo)"
cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
# In a directory of the user, any of the user's programs could change these files while we read them.
d="$PWD"
while :; do
	[ "$(stat -c %u "$d")" = 0 ] && [ -z "$(find "$d" -maxdepth 0 -perm /022)" ] \
		|| die "$d can be changed by other users; use the command in docs/INSTALL.md, which works in a root-only directory"
	[ "$d" != / ] || break
	d="$(dirname "$d")"
done

# ---- 1. checks (nothing is changed) -----------------------------------------------------------
say "checking the bundle and this system"
[ -s MANIFEST.sha256 ] || die "MANIFEST.sha256 missing"
sha256sum --quiet --strict -c MANIFEST.sha256 || die "the bundle is damaged; download it again"
unlisted="$(comm -13 <(sed -E 's/^[0-9a-f]{64}  //' MANIFEST.sha256 | sort) \
	<(find . -type f ! -name MANIFEST.sha256 | sort))"
[ -z "$unlisted" ] || die "files not in the manifest: $unlisted"
[ -z "$(find . ! -type f ! -type d -print -quit)" ] || die "unexpected links or devices in the bundle"
bi() { sed -n "s/^$1=//p" "${2:-BUILDINFO}" | head -n 1; }      # data, never sourced
new="$(bi app_version)" from="$(bi update_from)" wheel="$(bi app_wheel)"
[[ "$new" =~ ^[0-9]+(\.[0-9]+){2}$ && "$from" =~ ^[0-9]+(\.[0-9]+){2}$ ]] || die "bad versions in BUILDINFO"
[[ "$wheel" =~ ^osint_os-[0-9.]+-py3-none-any\.whl$ && -f "$wheel" ]] || die "bad app_wheel in BUILDINFO"
mapfile -t packages < packages.txt
mapfile -t removals < <(sed -n 's/^remove //p' remove.txt)
mapfile -t orphans < <(sed -n 's/^orphan //p' remove.txt)
mapfile -t unused < <(sed -n 's/^unused //p' remove.txt)
mapfile -t freed < <(sed -n 's/^frees //p' remove.txt)
for p in "${packages[@]}" "${removals[@]}" "${orphans[@]}" "${unused[@]}"; do
	[[ "$p" =~ ^[a-z0-9][a-z0-9.+-]+$ ]] || die "bad package name"
done
mapfile -t added < new-tools.txt
mapfile -t gone < libraries.gone
mapfile -t libraries < <(sed -nE 's/^([a-z0-9._-]+)==([^ ]+) .*/\1 \2/p' libraries.req)
readonly TOOL_NAME='^[a-z0-9][a-z0-9._-]{0,63}$'
for p in "${gone[@]}"; do [[ "$p" =~ $TOOL_NAME ]] || die "bad libraries.gone"; done
for t in "${added[@]}"; do
	[[ "$t" =~ $TOOL_NAME ]] && [ -s "rootfs/usr/share/osint-os/locks/$t.txt" ] || die "bad new-tools.txt"
done

[ -x "$VENV/bin/python" ] && [ -x "$INSTALL_TOOL" ] || [ -e "$BACKUP/complete" ] || die "this is not an OSINT OS system"
if [ -e /run/live/medium ] || grep -qw 'boot=live' /proc/cmdline; then
	die "this is a live session: changes vanish at shutdown. Install OSINT OS first, or use the new ISO"
fi
# only root may open it: whoever can read a file can also lock it
umask 077; exec 9>/run/osint-os-update.lock; umask 022
flock -n 9 || die "another update is running"
version() { "$VENV/bin/python" -I -c 'import osint_os; print(osint_os.__version__)'; }
migrate() { if [ -f "${2:-.}/migrate.sh" ]; then bash "${2:-.}/migrate.sh" "$1"; fi; }
installed() { [ "$(dpkg-query -W -f '${db:Status-Status}' "$1" 2>/dev/null)" = installed ]; }      # also when it is on hold
present() { local p; for p in "$@"; do ! installed "$p" || printf '%s\n' "$p"; done; }
APT=(apt-get -q -o DPkg::Lock::Timeout=300)
# unlocked <venv> <lock>: installed Python packages that the lock does not have. Fails when one that it has
# is missing or has another version.
unlocked() {
	"$1/bin/python" -I - "$2" <<'PY'
import re, sys
from importlib.metadata import distributions
def canon(name):
    return re.sub(r"[-_.]+", "-", name).lower()
with open(sys.argv[1], encoding="utf-8") as f:
    want = {canon(m[1]): m[2] for m in re.finditer(r"(?m)^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)", f.read())}
have = {canon(d.metadata["Name"]): d.version for d in distributions()}
if not want or any(have.get(n) != v for n, v in want.items()):
    sys.exit("installed packages and lock do not fit")
print("\n".join(sorted(have.keys() - want.keys())))
PY
}

# check_requirements <tool>: "pip check" as in install-tool: broken are only requirements that tools.lock.json does
# not accept as "omitted" or "overrides".
check_requirements() {
	local out rc=0 json=rootfs/etc/osint-os/tools.lock.json
	[ -f "$json" ] || json=/etc/osint-os/tools.lock.json
	out="$("$VENV/bin/python" -I -m pip --python "$TOOLS/$1/bin/python" check 2>&1)" || rc=$?
	[ "$rc" -ne 0 ] || return 0
	"$VENV/bin/python" -I - "$json" "$1" "$out" <<'PY'
import json, re, sys
path, name, out = sys.argv[1:]
with open(path, encoding="utf-8") as f:
    (tool,) = [t for t in json.load(f)["tools"] if t["name"] == name]
def names(field):
    return "|".join(map(re.escape, tool.get(field, []))) or "(?!)"
fine = re.compile(rf".* has requirement ({names('overrides')})[<>=!~,0-9a-zA-Z.]*, but you have .*"
                  rf"|.* requires ({names('omitted')}), which is not installed\.")
bad = [line for line in out.splitlines() if not fine.fullmatch(line)]
if bad or not out:
    sys.exit(f"{name}: pip check failed\n" + "\n".join(bad))
PY
}

# starts <tool>: as nobody, because the tool is third-party code
starts() {
	(cd / && setsid -w setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs --inh-caps=-all \
		--bounding-set=-all env -i HOME=/nonexistent PATH=/usr/bin:/bin LC_ALL=C.UTF-8 \
		timeout 120 "/usr/local/bin/$1" --help) >/dev/null
}

# put <mode> <file> <place>: "install" deletes the old file first, and what a power cut leaves then is an empty one.
# Programs that read a whole directory (sudo, apt, systemd, AppArmor) skip a name that starts with a dot.
put() {
	install -D -m "$1" -o root -g root "$2" "${3%/*}/.osint-new"
	mv -fT -- "${3%/*}/.osint-new" "$3"
}

readonly SIGNALS=(INT TERM HUP QUIT PIPE)
# put_back <saved directory> <place>: the place is never empty for longer than two renames, unless the disk is full
put_back() {
	if [ ! -d "$1" ]; then [ -d "$2" ]; return; fi      # moved by an earlier try, see below
	rm -rf -- "$2.restore" "$2.replaced"
	if ! cp -a -- "$1" "$2.restore"; then
		rm -rf -- "$2.restore" "$2"
		# a disk that is full: moving needs no space
		if [ "$(stat -c %d "$1")" = "$(stat -c %d "$(dirname "$2")")" ]; then mv -T -- "$1" "$2"; return; fi
		cp -a -- "$1" "$2.restore" || return 1
	fi
	[ ! -e "$2" ] || mv -T -- "$2" "$2.replaced"
	# rather the other version than none; the backup is still there
	mv -T -- "$2.restore" "$2" || { mv -T -- "$2.replaced" "$2"; return 1; }
	rm -rf -- "$2.replaced"
}
# drop_backup: after "complete" is gone, so that what a power cut leaves of the rest is never taken for a backup
drop_backup() { sync -f "$BACKUP" && rm -rf -- "$BACKUP" || echo "note: could not delete $BACKUP" >&2; }

# restore: put back what $BACKUP describes. Used on errors and after a power cut. Every step can be repeated;
# the backup stays until all of them worked.
restore() {
	local f p old names half dirs real bad=0 new_pkgs=() plan
	if [ ! -e "$BACKUP/complete" ] || [ ! -s "$BACKUP/version" ] || [ ! -s "$BACKUP/list" ] || [ ! -s "$BACKUP/packages" ] \
			|| { [ ! -d "$BACKUP/venv" ] && [ ! -d "$VENV" ]; }; then
		echo "osint-os-update: no complete backup in $BACKUP; nothing was touched" >&2
		return 1
	fi
	old="$(cat "$BACKUP/version")" || bad=1
	put_back "$BACKUP/venv" "$VENV" || bad=1
	for f in "$BACKUP"/tools/*/; do
		[ -d "$f" ] || continue
		f="$(basename "$f")" && [ -n "$f" ] || { bad=1; continue; }
		put_back "$BACKUP/tools/$f" "$TOOLS/$f" || bad=1
	done
	# tools that were not there before; also what install-tool leaves when it is killed
	while IFS= read -r f; do
		[[ "$f" =~ $TOOL_NAME ]] || continue
		rm -rf -- "${TOOLS:?}/$f" "$MANIFESTS/tool-$f.sha256."?????? "$MANIFESTS/tool-$f.sha256."??????.links \
			"/usr/local/bin/$f."?????? || bad=1
	done < <([ ! -f "$BACKUP/new-tools" ] || cat "$BACKUP/new-tools")
	rm -f -- "$MANIFESTS"/osint-os-venv.sha256.?????? "$MANIFESTS"/osint-os-venv.sha256.??????.links || bad=1
	while IFS= read -r f; do
		p="/$f"
		if [ -e "$BACKUP/files/$f" ] || [ -L "$BACKUP/files/$f" ]; then
			mkdir -p -- "$(dirname "/$f")" && rm -f -- "/$f.osint-restore" "${p%/*}/.osint-new" \
				&& cp -a -- "$BACKUP/files/$f" "/$f.osint-restore" && mv -fT -- "/$f.osint-restore" "/$f" || bad=1
		else
			rm -f -- "/$f" "${p%/*}/.osint-new" || bad=1
		fi
	done < "$BACKUP/list"
	migrate undo "$BACKUP" || echo "osint-os-update: warning: the undo step reported an error" >&2
	# the directories that the update made, the innermost first. One with something in it stays, and so does one that
	# somebody replaced by a link, or that lies behind one now
	dirs="$([ ! -f "$BACKUP/new-dirs" ] || sort -r "$BACKUP/new-dirs")" || bad=1
	while IFS= read -r p; do
		[ -n "$p" ] && [ -d "$p" ] || continue
		real="$(realpath -e -- "$p")" || { bad=1; continue; }
		[ "$real" = "$p" ] || continue
		rmdir -- "$p" 2>/dev/null || [ -n "$(find "$p" -maxdepth 0 ! -empty)" ] || bad=1
	done <<<"$dirs"
	systemctl daemon-reload 2>/dev/null
	dpkg --configure -a >/dev/null 2>&1
	# packages that were not there before and that this update brought, not what somebody installed after a power cut
	names="$(dpkg_names)" && names="$(comm -13 "$BACKUP/packages" - <<<"$names")" \
		&& names="$({ [ ! -f "$BACKUP/new-packages" ] || sort -u "$BACKUP/new-packages"; } | comm -12 - <(printf '%s\n' "$names"))" || bad=1
	# killed while unpacking: until such a package is gone, apt refuses every command, also security updates
	half="$(half_unpacked | comm -12 - <(printf '%s\n' "$names"))" || bad=1
	if [ "$bad" -eq 0 ] && [ -n "$half" ]; then
		mapfile -t new_pkgs <<<"$half"
		dpkg --force-remove-reinstreq --force-depends --purge "${new_pkgs[@]}" >/dev/null 2>&1
		names="$(dpkg_names | comm -12 - <(printf '%s\n' "$names"))" || bad=1
	fi
	if [ "$bad" -eq 0 ] && [ -n "$names" ]; then
		mapfile -t new_pkgs <<<"$names"
		plan="$(planned "${new_pkgs[@]}")"
		if [ -n "$plan" ] && [ -z "$(comm -13 <(printf '%s\n' "${new_pkgs[@]}" | sort) <(printf '%s\n' "$plan"))" ]; then
			"${APT[@]}" -y purge "${new_pkgs[@]}" >/dev/null || echo "osint-os-update: these new packages stay installed: ${new_pkgs[*]}" >&2
		else
			echo "osint-os-update: these new packages stay installed: ${new_pkgs[*]}" >&2
		fi
	fi
	if [ "$bad" -eq 0 ] && [ "$(version)" = "$old" ] && "$INSTALL_TOOL" --verify >/dev/null \
			&& sync -f /opt /usr /etc /boot "$BACKUP" && rm -f -- "$BACKUP/complete"; then
		drop_backup
		echo "osint-os-update: $(L "$old is back and intact" "$old 버전으로 되돌렸어요. 모두 정상이에요")" >&2
	else
		echo "osint-os-update: could not restore $old completely. Run the same command again: it tries that first
(is the disk full? then free some space before). Keep this backup: $BACKUP" >&2
		return 1
	fi
}
dpkg_names() { dpkg-query -W -f '${db:Status-Status} ${Package}\n' | sed -n '/^not-installed /d; /^config-files /d; s/^[^ ]* //p' | sort -u; }
# half_unpacked: packages that dpkg wants to have unpacked again
half_unpacked() { dpkg-query -W -f '${db:Status-Abbrev}|${Package}\n' | sed -n 's/^..R|//p' | sort -u; }
removed_names() { sed -nE 's/^(Purg|Remv) ([^ :]+).*/\2/p' | sort -u; }
# planned <names>: every package that purging <names> would remove
planned() { "${APT[@]}" -s --allow-remove-essential purge "$@" | removed_names; }

if [ -e "$BACKUP/complete" ]; then
	[ "$CHECK" -eq 0 ] || die "an earlier update was interrupted; run this without --check to put the previous version back first"
	say "an earlier update was interrupted: putting the previous version back first"
	trap '' "${SIGNALS[@]}"
	restore || exit 1
	trap - "${SIGNALS[@]}"
fi
rm -rf -- "$BACKUP"

# take_away <names>: "remove" leaves the files in /etc that the owner of the machine changed or that hold passwords;
# "purge" only for what the release had to drop ("remove NAME")
take_away() {
	local p dropped=() others=()
	for p in "$@"; do
		if [[ " ${removals[*]} " == *" $p "* ]]; then dropped+=("$p"); else others+=("$p"); fi
	done
	if [ "${#others[@]}" -gt 0 ]; then "${APT[@]}" -y --allow-remove-essential remove "${others[@]}" >/dev/null || return 1; fi
	if [ "${#dropped[@]}" -gt 0 ]; then "${APT[@]}" -y --allow-remove-essential purge "${dropped[@]}" >/dev/null || return 1; fi
}
# finish_removal: apt was killed in step 3. "dpkg --configure -a" does not finish a package that was half removed.
finish_removal() {
	local half names
	say "an earlier removal was interrupted: finishing it"
	dpkg --configure -a >/dev/null 2>&1 || true
	names="$(printf '%s\n' "${removals[@]}" "${unused[@]}" "${orphans[@]}" | sort -u)"
	# wanted state: remove or purge; state: anything but gone
	mapfile -t half < <(dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | sed -nE 's/^[rp][iHUFWt]. //p' \
		| sort -u | comm -12 - <(printf '%s\n' "$names"))
	[ "${#half[@]}" -gt 0 ] || return 0
	[ -z "$(comm -13 <(printf '%s\n' "$names") <(planned "${half[@]}"))" ] || return 0
	take_away "${half[@]}" || true
}

cur="$(version)" || die "the installed app does not start"
if [ "$cur" = "$new" ] && [ "$CHECK" -eq 0 ] && [ -n "$(dpkg --audit)" ]; then finish_removal; fi
if [ -n "$(dpkg --audit)" ]; then
	# "dpkg --configure -a" does not finish these
	stuck="$(dpkg-query -W -f '${db:Status-Abbrev}|${Package}\n' | sed -nE 's/^(..R|.H.|r[UFWt].)\|//p' | sort -u)"
	die "a package installation was interrupted; run first: sudo $(if [ -z "$stuck" ]; then echo 'dpkg --configure -a'
		else echo "apt-get install --reinstall ${stuck//$'\n'/ }"; fi)"
fi

# plan_removal: fills "going"; fails (reason in "why") if apt would remove anything that is not in the
# reviewed list.
plan_removal() {
	local plan extra
	why="apt cannot plan the removal of old packages; check: sudo apt-get check"
	mapfile -t going < <(present "${removals[@]}")
	[ "${#going[@]}" -gt 0 ] || return 0
	extra="$(apt-mark showhold | sed 's/:.*//' | sort -u | comm -12 - <(printf '%s\n' "${going[@]}" | sort -u))" || return 1
	if [ -n "$extra" ]; then why="you put packages on hold that $new drops. Release them first: sudo apt-mark unhold ${extra//$'\n'/ }"; return 1; fi
	plan="$(planned "${going[@]}")" && [ -n "$plan" ] || return 1
	extra="$(comm -23 <(printf '%s\n' "$plan") <(printf '%s\n' "${removals[@]}" | sort -u))"
	why="removing the packages that $new dropped would also remove: ${extra//$'\n'/ }
You installed something that needs a dropped package. Remove it first if you can do without it."
	[ -z "$extra" ]
}

# owned: packages that the owner of this machine installed by name or put on hold. The commands of earlier updates
# (the second pattern) do not count; the log of a new system has no installation in it.
owned() {
	apt-mark showhold | sed 's/:.*//'
	find /var/log/apt -name 'history.log*' -exec zcat -f {} + | awk '
		/^Start-Date: / { ours = 0 }
		/^Commandline: / {
			ours = /--no-install-recommends --no-remove /
			for (i = 2; !ours && i <= NF && $i !~ /^(re)?install$/; i++);
			for (i++; !ours && i <= NF; i++) if ($i !~ /^-/) { sub(/.*\//, "", $i); sub(/[_:=].*/, "", $i); print $i }
		}
		/^Install: / && !ours {
			sub(/^Install: /, ""); n = split($0, a, /\), /)
			for (i = 1; i <= n; i++) if (a[i] !~ /automatic/) { sub(/:.*/, "", a[i]); print a[i] }
		}' | sort -u
}
# plan_unused: fills "idle" (unused packages that go) and "stays" (those that stay, with the reason)
plan_unused() {
	local mine own needs plan extra signs held p again=1
	idle=() stays=()
	mapfile -t idle < <(present "${unused[@]}")
	[ "${#idle[@]}" -gt 0 ] || return 0
	why="cannot find out which packages you installed yourself (/var/log/apt)"
	own="$(owned)" && held="$(apt-mark showhold | sed 's/:.*//')" || return 1
	mapfile -t mine <<<"$own"
	mapfile -t mine < <(present "${mine[@]}")
	needs="$([ "${#mine[@]}" -eq 0 ] || dpkg-query -W -f '${Package}|${Recommends}\n' "${mine[@]}" \
		| sed -E 's/\([^)]*\)|:any//g; s/[ ,|]+/ /g; s/$/ /')" || return 1
	why="cannot find out which packages somebody uses"
	signs="$(migrate wanted)" || return 1
	mine=()
	for p in "${idle[@]}"; do
		extra="$(sed -n "s/^${p//./\\.}: //p" <<<"$signs")"
		if [ -n "$extra" ]; then stays+=("$p: ${extra//$'\n'/, }")
		elif [[ $'\n'"$held"$'\n' == *$'\n'"$p"$'\n'* ]]; then stays+=("$p: you put it on hold")
		elif [[ $'\n'"$own"$'\n' == *$'\n'"$p"$'\n'* ]]; then stays+=("$p: you installed it")
		elif [[ "$needs" == *" $p "* ]]; then stays+=("$p: a program that you installed recommends it")
		else mine+=("$p"); fi
	done
	idle=("${mine[@]}")
	why="apt cannot plan the removal of old packages; check: sudo apt-get check"
	while [ "$again" -eq 1 ] && [ "${#idle[@]}" -gt 0 ]; do
		again=0 mine=()
		plan="$(planned "${idle[@]}")" && [ -n "$plan" ] || return 1
		extra="$(outside <<<"$plan")"
		[ -n "$extra" ] || break
		for p in "${idle[@]}"; do
			plan="$(planned "$p")" && [ -n "$plan" ] || return 1
			extra="$(outside <<<"$plan")"
			if [ -z "$extra" ]; then mine+=("$p"); else stays+=("$p: needed by ${extra//$'\n'/ }"); again=1; fi
		done
		# together they would take something along that no single one does: keep them all
		[ "$again" -eq 1 ] || { for p in "${idle[@]}"; do stays+=("$p: apt would remove more with it"); done; mine=(); }
		idle=("${mine[@]}")
	done
}
# keep_rest: what apt would call unneeded once these packages are gone, and what the reviewed list does not name, is
# marked as wanted. "osint update" runs autoremove: it would take away parts of the desktop.
keep_rest() {
	local before after rest
	before="$(unneeded_now)" && after="$("${APT[@]}" -s --allow-remove-essential --auto-remove purge "$@" | removed_names)" \
		&& rest="$(comm -23 <(printf '%s\n' "$after") <(printf '%s\n' "$before" "$@" "${orphans[@]}" | sort -u))" || return 1
	[ -z "$rest" ] || xargs apt-mark manual >/dev/null <<<"$rest"
}
unneeded_now() { "${APT[@]}" -s autoremove | removed_names; }
# outside: the names on stdin that neither "idle" nor the strict list has. "frees NAME" in remove.txt: NAME needs one of
# them only until the step "before-removal"
outside() { comm -23 - <(printf '%s\n' "${idle[@]}" "${removals[@]}" "${freed[@]}" | sort -u); }

# idle_libraries: only those that apt itself calls unneeded AND the reviewed list names
idle_libraries() { [ "${#orphans[@]}" -eq 0 ] || comm -12 <(printf '%s\n' "${orphans[@]}" | sort -u) <(unneeded_now); }

# note_kept: "NAME: REASON" for the self-test, which must not call a fault what stays here on purpose. NAME is a package
# or one of the settings of migrate.sh. The file is there on every updated system, also when it is empty. What an
# earlier update kept counts as long as it is installed.
note_kept() {
	local all line name
	all="$(migrate settings)" && all+=$'\n'"$(printf '%s\n' "${stays[@]}")" || return 1
	while IFS= read -r line; do
		name="${line%%:*}"
		[[ $'\n'"$all" != *$'\n'"$name: "* ]] || continue
		if [[ "$name" =~ ^(ia32-emulation|debian-archive-keys)$ ]] || installed "$name"; then all+=$'\n'"$line"; fi
	done < <([ ! -f "$KEPT" ] || cat "$KEPT")
	rm -f -- "$KEPT.new"
	tr -cd '[:print:]\n' <<<"$all" | cut -c1-200 | sed '/^$/d' | sort > "$KEPT.new" && chmod 0644 "$KEPT.new" \
		&& mv -fT -- "$KEPT.new" "$KEPT"
}

# remove_packages: step 3, also reached when the bundle runs again on a finished system.
remove_packages() {
	migrate before-removal || return 1
	freed=()
	plan_removal && plan_unused || { echo "osint-os-update: $why" >&2; return 1; }
	note_kept || { echo "osint-os-update: cannot write $KEPT" >&2; return 1; }
	if [ "${#going[@]}" -gt 0 ] || [ "${#idle[@]}" -gt 0 ]; then
		say "$(L "removing packages that $new no longer ships" "$new 버전에 없는 패키지를 지우고 있어요")"
		keep_rest "${going[@]}" "${idle[@]}" || return 1
		take_away "${idle[@]}" "${going[@]}" || return 1
	fi
	migrate after-removal || return 1
	local unneeded
	mapfile -t unneeded < <(idle_libraries)
	if [ "${#unneeded[@]}" -gt 0 ]; then
		if [ -z "$(comm -13 <(printf '%s\n' "${unneeded[@]}") <(planned "${unneeded[@]}"))" ]; then
			take_away "${unneeded[@]}" || return 1
		else
			echo "note: some unneeded libraries stay installed; see: apt-get -s autoremove"
		fi
	fi
}
unfinished() {
	echo "osint-os-update: $(L "$new works, but old packages could not be removed. Restart the computer, then run the same command again." \
		"$new 버전은 설치됐지만 옛 패키지를 다 지우지 못했어요. 컴퓨터를 다시 시작한 뒤 같은 명령을 한 번 더 실행하세요.")" >&2
	exit 1
}
restart() {
	L "Restart the computer now: the firewall, services and menus of $new start with the next boot." \
		"이제 컴퓨터를 다시 시작하세요. $new 버전의 방화벽, 서비스, 메뉴는 다시 시작한 뒤부터 적용돼요."
	echo
}
# settle: what comes after the point of no return and needs no way back. Also when the finished bundle runs again: a
# power cut may have come first
settle() {
	if [ -d /sys/kernel/security/apparmor ]; then
		systemctl reload apparmor || echo "note: AppArmor profiles are reloaded at the next start"
	fi
	# Per-user settings are changed by the user's own account, so a link placed there leads nowhere else.
	[ -f migrate.sh ] || return 0
	while IFS=: read -r name _ uid _ _ home _; do
		[ "$uid" -ge 1000 ] && [ "$uid" -lt 60000 ] && [[ "$home" == /home/* ]] && [ -d "$home" ] || continue
		(cd / && setsid -w runuser -u "$name" -- env -i HOME="$home" PATH=/usr/bin:/bin LC_ALL=C.UTF-8 \
			timeout 60 /bin/bash -s user) < migrate.sh | tr -cd '[:print:]\n' | sed "s/^/$name: /" \
			|| echo "note: the settings of user $name were not changed"
	done < <(getent passwd)
}
nobody_works() {
	! pgrep -f 'osint_os\.(studio|cli)' >/dev/null \
		|| die "$(L "close OSINT Studio and running osint commands first, then run this again" \
			"먼저 OSINT Studio와 실행 중인 osint 명령을 닫고 다시 실행하세요")"
}

if [ "$cur" = "$new" ]; then
	[ "$(bi git_commit "$SHARE/BUILDINFO")" = "$(bi git_commit)" ] || die "$new is installed, but from another build"
	plan_removal && plan_unused || die "$why"
	left="$(idle_libraries)"
	if [ "${#going[@]}" -eq 0 ] && [ "${#idle[@]}" -eq 0 ] && [ -z "$left" ]; then todo=0; else todo=1; fi
	list "$(L "still to be removed:" "아직 지울 것:")" "${going[@]}" "${idle[@]}" ${left:+"${left//$'\n'/ }"}
	if [ "$CHECK" -eq 0 ]; then
		settle
		remove_packages || unfinished
	fi
	if [ "$todo" -eq 1 ]; then [ "$CHECK" -eq 1 ] || restart
	else L "OSINT OS $new is already installed; nothing to do" "OSINT OS $new 버전이 이미 설치되어 있어요. 할 일이 없어요"; echo; fi
	exit 0
fi
[ "$cur" = "$from" ] || die "this bundle updates $from, but $cur is installed"
command -v pgrep >/dev/null || die "pgrep missing (package procps)"
nobody_works
for d in /etc /opt /usr /var/lib; do
	[ -w "$d" ] || die "$d is read-only, so nothing can be changed. Restart the computer: that repairs a disk with errors"
done
cmp -s osint-os.lock "$SHARE/locks/osint-os.txt" \
	|| die "the installed libraries differ from the ones $new was built for; use the new ISO"
for t in "${added[@]}"; do
	for f in "$TOOLS/$t" "/usr/local/bin/$t"; do
		[ ! -e "$f" ] && [ ! -L "$f" ] || die "$f exists already, but $cur has no such tool. Move it away first"
	done
done
"$INSTALL_TOOL" --verify >/dev/null || die "the installed app was modified (see: osint tools verify); not updating"
# external tools with a smaller lock: "smaller[tool]" = what goes
declare -A smaller=()
while read -r _ _ path; do
	[[ "$path" =~ ^usr/share/osint-os/locks/([a-z0-9][a-z0-9._-]*)\.txt$ ]] && [ -d "$TOOLS/${BASH_REMATCH[1]}" ] || continue
	t="${BASH_REMATCH[1]}"
	[[ " ${added[*]} " != *" $t "* ]] || continue
	names="$(unlocked "$TOOLS/$t" "rootfs/$path")" || die "$t is not the one that $new was built for; use the new ISO"
	[ -z "$names" ] || smaller[$t]="$names"
done < rootfs.list
for t in "${added[@]}"; do
	# the wheels in the bundle fit this computer and its Python version
	"$VENV/bin/python" -I -m pip install -q --dry-run --ignore-installed --no-index --find-links wheels --require-hashes \
		--only-binary :all: --no-deps -r "rootfs/usr/share/osint-os/locks/$t.txt" >/dev/null \
		|| die "$t in this bundle does not fit this computer; use the new ISO"
done
if [ "${#libraries[@]}" -gt 0 ]; then
	"$VENV/bin/python" -I -m pip install -q --dry-run --force-reinstall --no-index --find-links libraries --require-hashes \
		--only-binary :all: --no-deps -r libraries.req >/dev/null \
		|| die "the libraries in this bundle do not fit this computer; use the new ISO"
fi
# space for two copies of what the update can put back (the backup, and the one that takes its place), and 1 GB for the rest
copies=("$VENV" libraries)
for t in "${!smaller[@]}"; do copies+=("$TOOLS/$t"); done
need="$(du -sck -- "${copies[@]}" | tail -n 1 | cut -f1)" files="$(du -sc --inodes -- "${copies[@]}" | tail -n 1 | cut -f1)"
need=$((need * 2 / 1024 + 1024)) files=$((files * 2 + 5000))
free="$(df --output=avail -k /opt /var/lib | tail -n +2 | sort -n | sed -n 1p)"
free=$((free / 1024))
[ "$free" -ge "$need" ] || die "$(L "the update needs $need MB of free space on the system disk while it runs, but only $free MB are free" \
	"업데이트하는 동안 시스템 디스크에 빈 공간 $need MB가 필요한데 $free MB만 남아 있어요")"
# btrfs has no fixed number of files: 0 in total
scarce="$(df --output=itotal,iavail /opt /var/lib | awk -v need="$files" 'NR > 1 && $1 > 0 && $2 < need { print $2 }')"
[ -z "$scarce" ] || die "the system disk has too many files: the update needs room for $files more"

# /etc belongs to the owner of the machine: a file there is only replaced while it is still the
# shipped one (our previous version, or the unchanged file of a Kali package).
conffiles="$(dpkg-query -W -f '${Conffiles}\n')"
pristine() { # <path> <sha256 of our previous version or ->
	[[ "$1" == etc/* ]] || return 0
	[ ! -L "/$1" ] || return 1      # none of ours is a link
	[ -e "/$1" ] || return 0
	sum="$(sha256sum "/$1")" || die "cannot read /$1"      # not "changed by the owner"
	[ "${sum%% *}" != "$2" ] || return 0
	[ "$2" = - ] || return 1
	# kali-menu and kali-themes copy their templates to /etc
	if cmp -s "/usr/share/kali-menu/$1" "/$1" || cmp -s "/usr/share/kali-themes/$1" "/$1"; then return 0; fi
	grep -qxF " /$1 $(md5sum "/$1" | cut -d' ' -f1)" <<<"$conffiles"
}
kept=() kept_removed=()
while read -r mode old path; do
	pristine "$path" "$old" && continue
	if [ "$mode" = delete ]; then kept_removed+=("/$path"); else cmp -s "rootfs/$path" "/$path" || kept+=("/$path"); fi
done < rootfs.list
# packages that the bundle brings, and packages to download
missing=() debs=() brought=()
for p in "${packages[@]}"; do
	if installed "$p"; then continue; fi
	file="$(find "$PWD/debs" -name "${p}_*.deb")"
	if [ -n "$file" ]; then brought+=("$p"); debs+=("$file"); else missing+=("$p"); fi
done
if [ "${#debs[@]}" -gt 0 ]; then
	plan="$("${APT[@]}" -s install --no-install-recommends --no-remove "${debs[@]}" | sed -nE 's/^(Inst|Purg|Remv) ([^ :]+).*/\2/p' | sort -u)" \
		|| die "apt cannot install the packages of this bundle; check: sudo apt-get check"
	[ "$plan" = "$(printf '%s\n' "${brought[@]}" | sort -u)" ] || die "the packages of this bundle would change others: ${plan//$'\n'/ }"
fi
if [ "${#missing[@]}" -gt 0 ]; then
	# Tor modes: through Tor or not at all (net-lib.sh exists since 0.4.0)
	if [ -r "$NET_LIB" ]; then
		# shellcheck source=/dev/null
		. "$NET_LIB"
		osint_net_setup || die "network mode unknown (check: osint net status)"
	elif [ "$(cat /run/osint-os/net-mode 2>/dev/null)" != direct ]; then
		die "$cur downloads packages only without Tor: switch to the direct mode first (osint net tor off)"
	fi
fi
plan_removal && plan_unused || die "$why"
migrate check || die "nothing was changed"

echo
L "OSINT OS $cur can be updated to $new" "OSINT OS $cur 버전을 $new 버전으로 업데이트할 수 있어요"; echo
list "$(L "packages to install, from this bundle:" "설치할 패키지 (이 파일에 들어 있음):")" "${brought[@]}"
list "$(L "packages to install from Kali:" "Kali에서 내려받아 설치할 패키지:")" "${missing[@]}"
list "$(L "new tools, from this bundle:" "새 도구 (이 파일에 들어 있음):")" "${added[@]}"
list "$(L "Python libraries of OSINT OS to replace or add, from this bundle:" "바꾸거나 더할 OSINT OS의 Python 라이브러리 (이 파일에 들어 있음):")" "${libraries[@]}"
list "$(L "Python libraries that OSINT OS no longer needs, to remove:" "OSINT OS에 더는 필요 없어서 지울 Python 라이브러리:")" "${gone[@]}"
list "$(L "packages to remove (no longer part of OSINT OS):" "지울 패키지 (OSINT OS에서 빠짐):")" "${going[@]}" "${idle[@]}"
list "$(L "packages that OSINT OS no longer needs, but that stay here:" "OSINT OS에는 필요 없지만 여기서는 남겨 둘 패키지:")" "${stays[@]}"
for t in "${!smaller[@]}"; do
	list "$(L "Python packages that $t does not need, to remove:" "$t에 필요 없어서 지울 Python 패키지:")" "${smaller[$t]//$'\n'/ }"
done
list "$(L "you changed these files; they stay, the new version is put next to them as *.dpkg-dist:" \
	"직접 고친 파일은 그대로 두고, 새 버전은 옆에 *.dpkg-dist로 저장해요:")" "${kept[@]}"
list "$(L "you changed these files; $new no longer has them, they stay:" \
	"직접 고친 파일이고 $new 버전에는 없지만 그대로 둬요:")" "${kept_removed[@]}"
L "Your cases, settings and API keys are not touched.
Space: $need MB while it runs, $free MB are free.
Time: a few minutes, on a slow computer half an hour or more. Leave the computer on and OSINT Studio closed.
If something goes wrong, $cur comes back by itself; after a power cut, run the same command again." \
	"사건, 설정, API 키는 건드리지 않아요.
공간: 진행하는 동안 $need MB가 필요해요. 지금 $free MB 비어 있어요.
시간: 몇 분, 느린 컴퓨터에서는 30분 넘게 걸려요. 그동안 컴퓨터를 끄지 말고 OSINT Studio는 닫아 두세요.
문제가 생기면 $cur 버전으로 저절로 돌아가요. 전원이 꺼졌다면 같은 명령을 다시 실행하세요."
echo
if [ "$CHECK" -eq 1 ]; then exit 0; fi

# ---- 2. backup --------------------------------------------------------------------------------
nobody_works      # the checks take a while
say "$(L "saving $cur" "$cur 버전을 저장하고 있어요")"
# "complete" goes first: without it nothing takes a half-deleted backup for a whole one
trap 'rm -f -- "$BACKUP/complete"; rm -rf -- "$BACKUP"; echo "osint-os-update: no backup (disk full?), so nothing was changed" >&2' EXIT
install -d -m 0700 "$BACKUP" "$BACKUP/files"
printf '%s\n' "$cur" > "$BACKUP/version"
dpkg_names > "$BACKUP/packages"
[ "${#added[@]}" -eq 0 ] || printf '%s\n' "${added[@]}" > "$BACKUP/new-tools"
printf '%s\n' "${brought[@]}" > "$BACKUP/new-packages"
[ ! -f migrate.sh ] || cp migrate.sh "$BACKUP/"
{
	cut -d' ' -f3- rootfs.list
	[ "${#kept[@]}" -eq 0 ] || printf '%s.dpkg-dist\n' "${kept[@]#/}"
	migrate files
	printf '%s\n' usr/lib/os-release etc/issue etc/issue.net etc/motd "${SHARE#/}/BUILDINFO" "${SUDOERS_SUMS#/}" \
		"${MANIFESTS#/}"/osint-os-venv.sha256{,.links}
	for t in "${!smaller[@]}" "${added[@]}"; do printf '%s\n' "${MANIFESTS#/}/tool-$t.sha256"{,.links}; done
	[ "${#added[@]}" -eq 0 ] || printf 'usr/local/bin/%s\n' "${added[@]}"
} | sort -u > "$BACKUP/list"
while IFS= read -r f; do
	[[ "$f" =~ ^(etc|usr|var/lib/osint-os)/[A-Za-z0-9._/@+-]+$ && "$f" != *..* ]] || die "bad path in the bundle: $f"
	[ ! -d "/$f" ] || [ -L "/$f" ] || die "/$f is a directory"
	[ ! -e "/$f" ] && [ ! -L "/$f" ] || (cd / && cp -a --parents -- "$f" "$BACKUP/files/")
done < "$BACKUP/list"
cp -a -- "$VENV" "$BACKUP/venv"
for t in "${!smaller[@]}"; do
	mkdir -p "$BACKUP/tools"
	cp -a -- "$TOOLS/$t" "$BACKUP/tools/$t"
done

rollback() {
	[ "$BASHPID" = "$$" ] || exit 1      # never in a subshell
	trap '' "${SIGNALS[@]}"
	trap - EXIT
	set +e
	echo "osint-os-update: $(L "FAILED, putting $cur back" "실패했어요. $cur 버전으로 되돌리고 있어요")" >&2
	restore
	exit 1
}
sync -f "$BACKUP"
: > "$BACKUP/complete"
trap rollback EXIT "${SIGNALS[@]}"
sync -f "$BACKUP"

# ---- 3. new packages (from the bundle, or signed by the Kali archive key and checked by apt) -------
if [ "${#debs[@]}" -gt 0 ]; then
	say "$(L "installing packages from the bundle: ${brought[*]}" "파일에 들어 있는 패키지를 설치하고 있어요: ${brought[*]}")"
	# apt's own user (_apt) may not look into root's private directory where the bundle lies
	"${APT[@]}" -o APT::Sandbox::User=root install -y --no-install-recommends --no-remove "${debs[@]}" >/dev/null
fi
if [ "${#missing[@]}" -gt 0 ]; then
	say "$(L "installing packages from Kali: ${missing[*]}" "Kali에서 패키지를 설치하고 있어요: ${missing[*]}")"
	# without the 90 MB "Contents" index of apt-file, which nothing here needs
	"${APT[@]}" -o APT::Update::Error-Mode=any -o APT::Get::List-Cleanup=false \
		-o Acquire::IndexTargets::deb::Contents-deb::DefaultEnabled=false update \
		|| { echo "osint-os-update: the Kali package lists could not be refreshed (offline, or is the clock wrong?)" >&2; false; }
	# the venvs belong to one Python version; if apt changed it, neither the new nor the old app would start
	plan="$("${APT[@]}" -s install --no-install-recommends --no-remove "${missing[@]}")"
	pythons="$(sed -nE 's/^Inst python3-minimal \[([0-9]+\.[0-9]+)[^]]*\] \(([0-9]+\.[0-9]+).*/\1 \2/p' <<<"$plan")"
	[ -z "$pythons" ] || [ "${pythons% *}" = "${pythons#* }" ] \
		|| { echo "osint-os-update: Kali would change Python $pythons with these packages; use the new ISO" >&2; false; }
	sed -nE 's/^Inst ([^ :]+).*/\1/p' <<<"$plan" >> "$BACKUP/new-packages"
	sync -f "$BACKUP"
	"${APT[@]}" -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
		install -y --no-install-recommends --no-remove "${missing[@]}"
fi

# ---- 4. app and system files ------------------------------------------------------------------
say "$(L "installing OSINT OS $new" "OSINT OS $new 버전을 설치하고 있어요")"
# the directories that are missing now, for "restore". Those of the packages are there already: dpkg removes them itself
while IFS= read -r f; do
	path="/$f"
	[ ! -d "${path%/*}" ] || continue
	d="$(realpath -m -- "${path%/*}")"
	while [ ! -e "$d" ] && [ ! -L "$d" ]; do printf '%s\n' "$d"; d="${d%/*}"; done
done < "$BACKUP/list" > "$BACKUP/new-dirs.part"
sort -u "$BACKUP/new-dirs.part" > "$BACKUP/new-dirs.sorted"
mv -fT -- "$BACKUP/new-dirs.sorted" "$BACKUP/new-dirs"
sync -f "$BACKUP"
# from here on no $(...) inside another command: only "name=$(...)" passes a failure on
sum="$(sha256sum "$wheel" | cut -d' ' -f1)"
printf 'osint-os==%s --hash=sha256:%s\n' "$new" "$sum" > "$BACKUP/app.req"
find "$VENV"/lib/python3*/site-packages/osint_os -type d -name __pycache__ -prune -exec rm -rf {} +
"$VENV/bin/python" -I -m pip install -q --no-index --find-links . --require-hashes --only-binary :all: \
	--no-deps --no-compile -r "$BACKUP/app.req"
compile=("$VENV"/lib/python3*/site-packages/osint_os)
if [ "${#gone[@]}" -gt 0 ]; then "$VENV/bin/python" -I -m pip uninstall -q -y "${gone[@]}"; fi
if [ "${#libraries[@]}" -gt 0 ]; then
	# from the bundle only; pip compares every file with the hashes of the lock
	"$VENV/bin/python" -I -m pip install -q --force-reinstall --no-index --find-links libraries --require-hashes \
		--only-binary :all: --no-deps --no-compile -r libraries.req
	compile=("$VENV/lib")
fi
"$VENV/bin/python" -I -m pip check >/dev/null
"$VENV/bin/python" -I -m compileall -q -f --invalidation-mode checked-hash "${compile[@]}" >/dev/null
while read -r mode old path; do
	case " ${kept[*]} ${kept_removed[*]} " in
		*" /$path "*) [ "$mode" = delete ] || put "$mode" "rootfs/$path" "/$path.dpkg-dist"; continue ;;
	esac
	if [ "$mode" = delete ]; then rm -f -- "/$path"; continue; fi
	# the image build may have set another mode. The mode of a link is always 777
	if [ -f "/$path" ] && [ ! -L "/$path" ]; then mode="$(stat -c %a "/$path")"; fi
	put "$mode" "rootfs/$path" "/$path"
	case "$path" in
		etc/sudoers.d/*)   # the self-test compares them with the shipped ones
			visudo -cqf "/$path"
			sed -i "\|  /$path\$|d" "$SUDOERS_SUMS"
			sha256sum "/$path" >> "$SUDOERS_SUMS" ;;
		etc/apparmor.d/abstractions/*|etc/apparmor.d/local/*|etc/apparmor.d/tunables/*) ;;
		etc/apparmor.d/*) apparmor_parser -Q -T -K "/$path" ;;
		etc/nftables.conf) nft -c -f /etc/nftables.conf ;;
	esac
done < rootfs.list
left="$(unlocked "$VENV" "$SHARE/locks/osint-os.txt")"      # every library has the version of the lock ...
for p in "${gone[@]}"; do [[ $'\n'"$left"$'\n' != *$'\n'"$p"$'\n'* ]]; done      # ... and those that go are gone
{ cat BUILDINFO; grep -E '^(python|preinstalled_tools)=' "$BACKUP/files/${SHARE#/}/BUILDINFO"; } > "$BACKUP/BUILDINFO"
[ "${#added[@]}" -eq 0 ] || sed -i "s/^preinstalled_tools=.*/& ${added[*]}/" "$BACKUP/BUILDINFO"
put 0644 "$BACKUP/BUILDINFO" "$SHARE/BUILDINFO"
if [ -x "$BRAND" ]; then "$BRAND" --names; fi      # the version in os-release and in the login texts (since 1.0.1)
systemctl daemon-reload
migrate apply
chown -R root:root "$VENV"
chmod -R u+rwX,go+rX,go-w "$VENV"
env -u SUDO_UID "$INSTALL_TOOL" --seal-app
for t in "${added[@]}"; do
	env -u SUDO_UID "$INSTALL_TOOL" --offline "$PWD/wheels" "$t"
	starts "$t"
done
for t in "${!smaller[@]}"; do
	mapfile -t names <<<"${smaller[$t]}"
	"$VENV/bin/python" -I -m pip --python "$TOOLS/$t/bin/python" uninstall -q -y "${names[@]}"
	left="$(unlocked "$TOOLS/$t" "$SHARE/locks/$t.txt")"
	[ -z "$left" ]
	check_requirements "$t"
	starts "$t"
	# the same two lists as write_manifest in install-tool
	(cd "$TOOLS/$t" && find . -type f -print0 | sort -z | xargs -0r sha256sum --) > "$MANIFESTS/tool-$t.sha256"
	(cd "$TOOLS/$t" && find . -type l -printf '%p -> %l\n' | sort) > "$MANIFESTS/tool-$t.sha256.links"
done

# ---- 5. verify --------------------------------------------------------------------------------
now="$(/usr/local/bin/osint --version)"
[ "$now" = "osint-os $new" ]
"$INSTALL_TOOL" --verify >/dev/null
sync -f /opt /usr /etc /boot "$BACKUP"
trap '' "${SIGNALS[@]}"
rm -f -- "$BACKUP/complete"      # the point of no return
trap - EXIT
drop_backup
trap - "${SIGNALS[@]}"

# ---- 6. what does not need a way back -------------------------------------------------------------
settle
removed=1
remove_packages || removed=0
say "$(L "OSINT OS $new is installed" "OSINT OS $new 버전을 설치했어요")"
list "$(L "your own version of these files was kept; the new one is next to it (*.dpkg-dist). Merge them:
protections that need the new version do not work before (see: osint doctor)" "직접 고친 파일은 그대로 뒀고, 새 버전은 옆에 있어요(*.dpkg-dist). 두 파일을 합치세요.
그전에는 새 버전이 필요한 보호 기능이 작동하지 않아요(확인: osint doctor):")" "${kept[@]}"
list "$(L "$new no longer has these files; yours were kept:" "$new 버전에 없는 파일이지만 직접 고쳐서 남겨 뒀어요:")" "${kept_removed[@]}"
[ "$removed" -eq 1 ] || unfinished
restart
