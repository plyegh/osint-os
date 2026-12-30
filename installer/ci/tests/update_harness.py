"""Runs installer/update/apply.sh against a made-up system in a temporary directory and breaks one of its
commands at a time (role 9). Offline, no root.

The script is the real one; only its absolute paths point into the temporary root. Its PATH has nothing but one
dispatcher under the name of every command it may call. The dispatcher logs the call, breaks it if "faults"
says so, and otherwise runs the real command, or a small fake where that needs root or Kali.
"""
# ruff: noqa: E501 - shell text in a string
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess  # nosec B404 - fixed argv
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
APPLY = REPO / "installer/update/apply.sh"
OLD, NEW = "1.0.1", "2.0.0"      # the way that users go: no release in between was published complete
COMMANDS = """apparmor_parser apt-get basename bash cat chmod chown cmp comm cp cut df dirname dpkg dpkg-query du env
apt-mark awk find flock getent grep head id install md5sum mkdir mv nft pgrep readlink realpath rm rmdir runuser sed setpriv setsid
sha256sum sort stat sync systemctl tail timeout tr visudo xargs zcat""".split()

DISPATCH = r"""#!/bin/sh
R='@ROOT@' H='@HOME@'
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
name="${0##*/}"
case "$0" in "$R"/opt/osint-os/venv/bin/python) name=app-python ;; "$R"/opt/*/python) name=tool-python ;; esac
line="$name $*"
case "$line" in *"
"*) line="$(printf '%s' "$line" | tr '\n' ' ')" ;; esac
printf '%s\n' "$line" >> "$H/log"
P="$R/var/lib/packages" A="$R/opt/osint-os/venv"
run() {
	case "$name" in
		id) echo 0 ;;
		df) case "$*" in *itotal*) printf 'I A\n9 9999999\n0 0\n' ;; *) printf 'Avail\n9999999\n9999999\n' ;; esac ;;
		pgrep) return 1 ;;
		chown|flock|visudo|apparmor_parser|nft|systemctl|getent) ;;
		install)
			while [ "$1" = -D ] || [ "$1" = -d ] || [ "$1" = -m ] || [ "$1" = -o ] || [ "$1" = -g ]; do
				case "$1" in -m) set -- "$@" -m "$2"; shift 2 ;; -o|-g) shift 2 ;; *) set -- "$@" "$1"; shift ;; esac
			done
			install "$@" ;;
		setsid) shift; next="$1"; shift; "$H/bin/$next" "$@" ;;
		setpriv) while [ "${1#--}" != "$1" ]; do shift; done; "$@" ;;
		apt-mark) if [ "$1" = showhold ]; then cat "$H/held"; fi ;;
		dpkg) if [ "$1" = --force-remove-reinstreq ]; then
				for n in "$@"; do sed -i "/^$n\$/d" "$P" "$H/unpacked"; done; return; fi
			[ "$1" != --audit ] || [ ! -s "$H/unpacked" ] || echo "$(cat "$H/unpacked") must be reinstalled"
			[ "$1" != --audit ] || [ ! -e "$H/stop" ] && [ ! -e "$H/killed" ] || echo "stop here" ;;
		dpkg-query)
			case "$*" in
				*Conffiles*) ;;
				*Recommends*) shift 3; for n in "$@"; do sed -n "s/^$n recommends /$n|/p" "$H/needs"; done ;;
				*'Status-Abbrev} ${Package}'*) sed 's/^/ii  /' "$P"; sed 's/^/pF  /' "$H/killed" ;;
				*'Status-Abbrev}|${Package}'*) sed 's/^/ii |/' "$P"; sed 's/^/iHR|/' "$H/unpacked"; [ ! -e "$H/killed" ] || sed 's/^/pF |/' "$H/killed" ;;
				*Status-Abbrev*) grep -qx "$4" "$P" || return 1; if grep -qx "$4" "$H/held"; then printf 'hi '; else printf 'ii '; fi ;;
				*'Status-Status}') return 1 ;;
				*'Status-Status} ${Package}'*) sed 's/^/installed /' "$P" ;;
				*Status-Status*) grep -qx "$4" "$P" && printf installed ;;
				*) sed 's/^/installed /' "$P" ;;
			esac ;;
		apt-get)
			if [ -s "$H/unpacked" ]; then echo "E: The package $(cat "$H/unpacked") needs to be reinstalled" >&2; return 100; fi
			sim='' what='' names=''
			while [ $# -gt 0 ]; do
				case "$1" in
					-s) sim=1 ;; -o) shift ;; -*) ;;
					install|purge|remove|update|autoremove) what=$1 ;; *) n="${1##*/}"; names="$names ${n%%_*}" ;;
				esac
				shift
			done
			for n in $names; do
				if [ "$sim$what" = 1purge ]; then echo "Purg $n [1]"; sed -n "s/^\(.*\) needs $n\$/Purg \1 [1]/p" "$H/needs"
				elif [ "$sim$what" = 1install ]; then echo "Inst $n (1 Kali)"
					if [ "$n" = new-lang ]; then cat "$H/also-deb" 2>/dev/null || true; else cat "$H/also" 2>/dev/null || true; fi
				elif [ "$what" = purge ] || [ "$what" = remove ]; then grep -qsx "$n" "$H/killed" && rm "$H/killed"; sed -i "/^$n\$/d" "$P"
				elif [ "$what" = install ]; then echo "$n" >> "$P"
					if [ -e "$H/unpacking" ]; then echo "$n" > "$H/unpacked"; kill -9 0; fi
				fi
			done ;;
		install-tool)
			if [ "$1" = --seal-app ]; then (cd "$A" && find . -type f | sort | xargs sha256sum) > "$R/var/lib/osint-os/manifests/osint-os-venv.sha256"
			elif [ "$1" = --offline ]; then
				test -s "$2/osint_new-1-py3-none-any.whl"
				mkdir -p "$R/opt/osint-os/tools/$3/bin"
				echo part > "$R/usr/local/bin/$3.abc123"; echo part > "$R/var/lib/osint-os/manifests/tool-$3.sha256.abc123"
				[ ! -e "$H/half" ] || kill -9 0
				rm "$R/usr/local/bin/$3.abc123" "$R/var/lib/osint-os/manifests/tool-$3.sha256.abc123"
				echo lib > "$R/opt/osint-os/tools/$3/bin/python"
				printf '#!/bin/sh\nexit 0\n' > "$R/usr/local/bin/$3"; chmod 755 "$R/usr/local/bin/$3"
				(cd "$R/opt/osint-os/tools/$3" && find . -type f | xargs sha256sum) > "$R/var/lib/osint-os/manifests/tool-$3.sha256"
				: > "$R/var/lib/osint-os/manifests/tool-$3.sha256.links"
			else
				for n in "$R"/opt/osint-os/tools/*/; do n="$(basename "$n")"
					(cd "$R/opt/osint-os/tools/$n" && sha256sum --quiet -c "$R/var/lib/osint-os/manifests/tool-$n.sha256") || return 1; done
				(cd "$A" && sha256sum --quiet -c "$R/var/lib/osint-os/manifests/osint-os-venv.sha256")
			fi ;;
		osint) echo "osint-os $(cat "$A/lib/python3.x/site-packages/osint_os/version")" ;;
		maigret) test -e "$R/opt/osint-os/tools/maigret/lib/maigret==1" ;;
		tool-python) (cd "$R/opt/osint-os/tools/maigret/lib" && ls | grep == | grep -vxFf "$H/lock" | sed 's/==.*//' || true) ;;
		app-python)
			site="$A/lib/python3.x/site-packages"
			case "$*" in
				*__version__*) cat "$A/lib/python3.x/site-packages/osint_os/version" ;;
				*" uninstall "*)
					case "$*" in *" --python "*) site="$R/opt/osint-os/tools/maigret/lib" ;; esac
					while [ "$1" != -y ]; do shift; done; shift
					for n in "$@"; do rm -f "$site/$n=="*; done ;;
				*" --dry-run "*libraries.req) test -s libraries/x-2-py3-none-any.whl ;;
				*" install "*libraries.req) rm -f "$site/x==1"; [ -e "$H/lazy" ] || echo lib > "$site/x==2"; echo lib > "$site/added==1" ;;
				*" --dry-run "*) test -s wheels/osint_new-1-py3-none-any.whl ;;
				*" --python "*" check") cat "$H/check"; [ ! -s "$H/check" ] ;;
				*" install "*) echo new > "$A/lib/python3.x/site-packages/osint_os/new.py"
					echo '@NEW@' > "$A/lib/python3.x/site-packages/osint_os/version" ;;
				"-I - "*/locks/osint-os.txt)
					while read -r n; do [ -e "$site/$n" ] || exit 1; done < "$3"
					echo pip; (cd "$site" && ls | grep == | grep -vxFf "$3" | sed 's/==.*//' || true) ;;
				"-I - "*) shift; exec python3 -I "$@" ;;
			esac ;;
		*) "$name" "$@" ;;
	esac
}
i=0
while IFS='	' read -r mode n what <&3; do
	i=$((i + 1))
	case "$mode" in
		full) # the disk is full from the first backup or rollback copy on
			if [ "$name" = cp ] && [ -e "$H/full-now" ]; then echo "no space left" >&2; exit 1; fi
			[ "$line" != "$what" ] || : > "$H/full-now" ;;
		*) [ "$line" = "$what" ] && [ "$(grep -cxF -- "$line" "$H/log")" -ge "$n" ] && mkdir "$H/hit/$i" 2>/dev/null || continue
			case "$mode" in
				fail) exit 1 ;;
				late) run "$@"; exit 1 ;;
				cut) kill -9 0 ;;
				cutlate) run "$@"; kill -9 0 ;;
				int) kill -INT 0 ;;
				term) read -r _ _ _ _ group _ < /proc/$$/stat; kill -TERM "$group" ;;
			esac ;;
	esac
done 3< "$H/faults"
exec 3<&-
case "$name" in cat|sed|sort|cut|cp|mv|rm|mkdir|dirname|basename|stat|sync|sha256sum|md5sum|comm|find|bash|chmod|head|tail|tr) exec "$name" "$@" ;; esac
run "$@"
"""

HISTORY = """
Start-Date: 2026-01-01  00:00:00
Commandline: apt-get -q -o DPkg::Lock::Timeout=300 install -y --no-install-recommends --no-remove idle-tool
Install: idle-tool:amd64 (1)
End-Date: 2026-01-01  00:00:01

Start-Date: 2026-01-02  00:00:00
Commandline: packagekit role='install-packages'
Install: libx:amd64 (1, automatic), idle-tool:amd64 (1, automatic), wished-tool:amd64 (1)
End-Date: 2026-01-02  00:00:01
"""

MIGRATE = """set -euo pipefail
case "$1" in
	files) echo etc/migrated.conf ;;
	wanted) echo 'panel-tool: it is in a panel' ;;
	settings) echo 'ia32-emulation: i386' ;;
	before-removal) if [ -e '{home}/frees' ]; then : > '{home}/needs'; fi ;;
	user) echo 'settings done' ;;
	apply) cat '{root}/etc/migrated.conf' > /dev/null; echo new > '{root}/etc/migrated.conf' ;;
esac
"""


def patched(text: str, root: Path, stubs: Path) -> str:
    """The same script with <root> in front of every absolute path."""
    def once(a: str, b: str) -> None:
        nonlocal text
        assert text.count(a) == 1, a
        text = text.replace(a, b)
    text = re.sub(r"(?m)^\s*#(?!!).*\n", "", text)
    once("PATH=/usr/sbin:/usr/bin:/sbin:/bin\n", f"PATH={stubs}\n")
    once("while :; do\n", "while false; do\n")      # "only root can change this directory"
    text = text.replace("#/}", f'#"{root}"/}}').replace("cd / ", f"cd {root} ")
    text = re.sub(r"(?<![\w}])/(?=\$(?:f|path|1|home)\b)", f"{root}/", text)
    text = re.sub(r"(?<![\w}*$])/(?=(?:opt|usr|var|run|proc|etc|sys|home|root|boot)\b)(?!usr/bin:/bin)", f"{root}/", text)
    left = re.findall(r".*(?<![\w}*$^])/(?:opt|usr|var|run|proc|etc|sys|home|boot|\$\w).*", text.replace(f"{root}/", ""))
    left = [x for x in left if "PATH=/usr/bin:/bin" not in x]      # for other users, after setpriv and runuser
    assert not left, f"not redirected: {left}"
    return text


def write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


class System:
    """One made-up installed system (version OLD) and an unpacked bundle for NEW."""

    def __init__(self, base: Path, apply: str | None = None):
        self.base, self.root, self.home, self.bundle = base, base / "root", base / "h", base / "bundle"
        self.backup = self.root / "var/lib/osint-os/update-backup"
        stubs = self.home / "bin"
        stubs.mkdir(parents=True)
        dispatch = DISPATCH.replace("@ROOT@", str(self.root)).replace("@HOME@", str(self.home)).replace("@NEW@", NEW)
        for name in COMMANDS:
            write(stubs / name, dispatch, 0o755)
        for name in ("log", "faults", "held", "unpacked"):
            write(self.home / name, "")
        write(self.home / "lock", "maigret==1\n")
        write(self.home / "check", "maigret 1 requires flask, which is not installed.\n")
        r = self.root
        for name in ("opt/osint-os/venv/bin/python", "opt/osint-os/tools/maigret/bin/python",
                     "usr/lib/osint-os/install-tool", "usr/local/bin/osint", "usr/local/bin/maigret"):
            write(r / name, dispatch, 0o755)
        app = r / "opt/osint-os/venv/lib/python3.x/site-packages/osint_os"
        write(app / "version", OLD + "\n")
        write(app / "__pycache__/x.pyc", "old")
        for name in ("x==1", "gone==1"):
            write(app.parent / name, "lib")
        (r / "opt/osint-os/venv/lib64").symlink_to("lib")
        for name in ("maigret==1", "flask==1"):
            write(r / "opt/osint-os/tools/maigret/lib" / name, name)
        write(r / "var/lib/packages", "base\nidle-tool\nmine\nold-tool\nwished-tool\nneeded-tool\npanel-tool\nthing\n")
        # thing: a package from elsewhere (dpkg -i), which the log of apt does not have
        write(self.home / "needs", "thing needs needed-tool\n")
        write(r / "var/log/apt/history.log", HISTORY)
        write(r / "proc/cmdline", "quiet\n")
        (r / "run").mkdir()
        (r / "boot").mkdir()
        share = r / "usr/share/osint-os"
        write(share / "locks/osint-os.txt", "gone==1\nx==1\n")
        write(share / "locks/maigret.txt", "flask==1\nmaigret==1\n")
        write(share / "BUILDINFO", f"app_version={OLD}\npython=3.x\n")
        write(r / "etc/migrated.conf", "old\n")
        write(r / "etc/kept.conf", "changed by the owner\n")
        write(r / "usr/lib/osint-os/net-lib.sh", "osint_net_setup() { :; }\n")
        write(r / "usr/lib/osint-os/changed", "old\n", 0o755)
        write(r / "usr/lib/osint-os/deleted", "old\n")
        write(r / "usr/lib/osint-os/selftest/sudoers.sha256", f"old  {r}/etc/sudoers.d/osint\n")
        write(r / "etc/sudoers.d/osint", "old\n", 0o440)
        write(r / "etc/osint-os/tools.lock.json", '{"tools": []}')
        manifests = r / "var/lib/osint-os/manifests"
        manifests.mkdir(parents=True)
        for tree, name in (("venv", "osint-os-venv"), ("tools/maigret", "tool-maigret")):
            files = sorted(p for p in (r / "opt/osint-os" / tree).rglob("*") if p.is_file() and not p.is_symlink())
            write(manifests / f"{name}.sha256", "".join(
                f"{sha(p)}  ./{p.relative_to(r / 'opt/osint-os' / tree)}\n" for p in files))
            write(manifests / f"{name}.sha256.links", "")

        b = self.bundle
        write(b / "apply.sh", patched(apply or APPLY.read_text(), r, stubs))
        write(b / "migrate.sh", MIGRATE.format(root=r, home=self.home))
        wheel = f"osint_os-{NEW}-py3-none-any.whl"
        write(b / wheel, "wheel")
        write(b / "BUILDINFO", f"app_version={NEW}\nupdate_from={OLD}\napp_wheel={wheel}\ngit_commit=c\n")
        write(b / "osint-os.lock", "gone==1\nx==1\n")
        write(b / "libraries.req", "".join(f"{pin} \\\n    --hash=sha256:{'0' * 64}\n" for pin in ("added==1", "x==2")))
        write(b / "libraries.gone", "gone\n")
        write(b / "libraries/x-2-py3-none-any.whl", "wheel")
        write(b / "packages.txt", "new-lang\nnew-tool\n")
        write(b / "debs/new-lang_1_all.deb", "deb")
        write(b / "new-tools.txt", "osint-new\n")
        write(b / "wheels/osint_new-1-py3-none-any.whl", "wheel")
        write(b / "remove.txt", "remove old-tool\nunused idle-tool\nunused wished-tool\nunused needed-tool\nunused panel-tool\n")
        rows = [("0644", "usr/share/osint-os/locks/osint-new.txt", "lock"),
                ("0644", "usr/share/osint-os/locks/osint-os.txt", "added==1\nx==2"),
                ("0644", "usr/lib/osint-os/tool-shims/osint-new.py", "new"), ("0755", "usr/lib/osint-os/changed", "new"), ("0644", "usr/lib/osint-os/added", "new"),
                ("0644", "etc/kept.conf", "new"), ("0440", "etc/sudoers.d/osint", "new"),
                ("0644", "etc/apparmor.d/osint-x", "new"), ("0644", "usr/share/osint-os/locks/maigret.txt", "maigret==1"),
                ("0644", "etc/osint-os/tools.lock.json", json.dumps(
                    {"tools": [{"name": "maigret", "omitted": ["flask"], "overrides": ["attrs"]}]}))]
        lines = ["delete - usr/lib/osint-os/deleted"]
        for mode, path, text in rows:
            old = r / path
            known = sha(old) if old.exists() and path != "etc/kept.conf" else "-"
            write(b / "rootfs" / path, text + "\n", int(mode, 8))
            lines.append(f"{mode} {known} {path}")
        write(b / "rootfs.list", "\n".join(lines) + "\n")
        self.seal()

    def seal(self) -> None:
        files = sorted(p for p in self.bundle.rglob("*") if p.is_file() and p.name != "MANIFEST.sha256")
        write(self.bundle / "MANIFEST.sha256", "".join(f"{sha(p)}  ./{p.relative_to(self.bundle)}\n" for p in files))

    def run(self, *faults: tuple[str, int, str], stop: bool = False, half: bool = False, unpacking: bool = False,
            args: tuple[str, ...] = (), lang: str = "C") -> subprocess.CompletedProcess:
        """stop: end right after the point where an interrupted update was put back. half: power cut while the new
        tool is being installed. unpacking: power cut while dpkg unpacks the first new package."""
        write(self.home / "log", "")
        write(self.home / "faults", "".join(f"{m}\t{n}\t{line}\n" for m, n, line in faults))
        shutil.rmtree(self.home / "hit", ignore_errors=True)
        (self.home / "hit").mkdir()
        self.faults = sum(m != "full" for m, _, _ in faults)
        for flag in ("full-now", "stop", "half", "unpacking"):
            (self.home / flag).unlink(missing_ok=True)
        for name, on in (("stop", stop), ("half", half), ("unpacking", unpacking)):
            if on:
                write(self.home / name, "")
        # a group of its own: "cut" and "int" reach all of its processes and nothing else
        p = subprocess.Popen(["/bin/bash", str(self.bundle / "apply.sh"), *args], start_new_session=True,  # nosec B603
                             env=os.environ | {"LANG": lang, "LC_ALL": "", "LC_MESSAGES": "", "TERM": "xterm"}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            out, _ = p.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            raise
        return subprocess.CompletedProcess(p.args, p.returncode, out, None)

    def steps(self) -> list[tuple[int, str]]:
        """Every command of the last run: (how often this same line was there before + 1, line)."""
        seen: dict[str, int] = {}
        out = []
        for line in (self.home / "log").read_text().splitlines():
            seen[line] = seen.get(line, 0) + 1
            out.append((seen[line], line))
        return out

    @property
    def hit(self) -> bool:
        """Every fault was reached."""
        return len(list((self.home / "hit").iterdir())) == self.faults

    @property
    def recoverable(self) -> bool:
        return (self.backup / "complete").exists()

    def app(self) -> str:
        """Version of the app, "" if it is gone."""
        f = self.root / "opt/osint-os/venv/lib/python3.x/site-packages/osint_os/version"
        return f.read_text().strip() if f.exists() and (self.root / "opt/osint-os/venv/bin/python").exists() else ""

    def state(self, exact: bool = True) -> dict[str, tuple]:
        """Every file and directory of the system. A backup without "complete" is rubbish that the next run deletes.

        exact: with times. Otherwise comparable with another System."""
        out = {}
        for top, dirs, files in os.walk(self.root):
            if Path(top) == self.backup:
                dirs.clear()
                continue
            out[f"{Path(top).relative_to(self.root)}/"] = (oct(os.stat(top).st_mode), "directory", 0)
            for name in files + [d for d in dirs if (Path(top) / d).is_symlink()]:
                p = Path(top) / name
                key = str(p.relative_to(self.root))
                if key.startswith("run/"):
                    continue
                st = p.lstat()
                content = os.readlink(p) if p.is_symlink() else p.read_text()
                if not exact:       # paths, and hashes of files with paths in them
                    content = re.sub(r"(?m)^.*/python\n", "", content.replace(str(self.base), "@"))
                out[key] = (oct(st.st_mode), content, st.st_mtime_ns if exact and key != "var/lib/packages" else 0)
        return out


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()
