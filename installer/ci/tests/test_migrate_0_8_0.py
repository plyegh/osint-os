"""installer/update/migrations/0.8.0/migrate.sh on made-up systems (role 9). Offline, no root: the script is
the real one with its paths in a temporary directory, and small stand-ins for dpkg and for changing the user."""
# ruff: noqa: E501 - lines of shell, apt sources and tables of cases
import hashlib
import os
import re
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
MIGRATE = REPO / "installer/update/migrations/0.8.0/migrate.sh"
CRONTAB = "17 * * * * root run-parts /etc/cron.hourly\n"
APT_FILE = "Acquire::IndexTargets {}\n"
STUBS = {
    "dpkg": 'case "$1" in --print-architecture) echo amd64 ;; --print-foreign-architectures) cat "$R/foreign" ;; esac',
    "dpkg-query": 'case "$1" in\n-S) grep -qxF "$2" "$R/owned" ;;\n-W) cat "$R/conffiles/$4" ;;\n-L) cat "$R/files/$2" ;;\nesac',
    "getent": 'cat "$R/passwd"',
    # runuser -u <name> -- <command>: notes the name, and runs it
    "runuser": 'echo "$2" >> "$R/asked"; shift 3; exec "$@"',
}


class Machine:
    def __init__(self, base: Path):
        self.root = base / "root"
        self.bin = base / "bin"
        self.home = self.root / "home/anna"
        self.write("foreign", "")
        self.write("owned", f"{self.root}/etc/cron.daily/dpkg\n")
        self.write("passwd", f"root:x:0:0::/root:/bin/sh\nanna:x:1000:1000::{self.home}:/bin/zsh\n")
        self.write("conffiles/cron-daemon-common", self.conffile("/etc/crontab", CRONTAB))
        self.write("conffiles/apt-file", self.conffile("/etc/apt/apt.conf.d/50apt-file.conf", APT_FILE))
        self.write("files/xfce4-timer-plugin", f"{self.root}/usr/share/xfce4/panel/plugins/xfce4-timer-plugin.desktop\n")
        self.write("etc/crontab", CRONTAB)
        self.write("etc/cron.daily/dpkg", "x")
        self.write("etc/cron.d/.placeholder", "")
        for name in ("pap-secrets", "chap-secrets"):
            text = '# Secrets\n*\thostname\t""\t*\n'
            self.write(f"usr/share/ppp/{name}", text)
            self.write(f"etc/ppp/{name}", text)
        self.write("usr/share/ppp/provider.peer", "noauth\n")
        self.write("etc/ppp/peers/provider", "noauth\n")
        self.write("etc/apt/sources.list", "deb https://kali.download/kali kali-rolling main\n")
        self.write("root/.keep", "")
        self.write("home/anna/.keep", "")
        self.write("remove.txt", "unused xfce4-timer-plugin\nunused cron\nunused ppp\n")
        self.bin.mkdir()
        for name, body in STUBS.items():
            (self.bin / name).write_text(f'#!/bin/bash\nR="{self.root}"\n{body}\n')
            (self.bin / name).chmod(0o755)
        text = MIGRATE.read_text()
        text = re.sub(r"(?m)^#(?!!).*\n", "", text)
        text = re.sub(r"(?<![\w}$*])/(?=(?:etc|var|root|home|usr/share|usr/lib|usr/bin/apt-file)\b)", f"{self.root}/", text)
        assert text.count("PATH=/usr/bin:/bin") == 1 and "/usr/bin/python3" in text
        self.script = base / "migrate.sh"
        self.script.write_text(text)

    def conffile(self, path: str, text: str) -> str:
        return f"\n {self.root}{path} {hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()}\n"

    def write(self, name: str, text: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def run(self, phase: str) -> subprocess.CompletedProcess:
        env = {"PATH": f"{self.bin}:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
        r = subprocess.run(["bash", str(self.script), phase], cwd=self.root, env=env, capture_output=True, text=True,
                           check=False, timeout=100)
        assert r.returncode == 0, r.stderr
        return r

    def signs(self) -> dict[str, str]:
        out = {}
        for line in self.run("wanted").stdout.splitlines():
            name, why = line.split(": ", 1)
            out[name] = why.replace(str(self.root), "")
        return out


@pytest.fixture
def pc(tmp_path) -> Machine:
    return Machine(tmp_path)


def test_a_system_as_it_was_installed_shows_no_use(pc):
    assert pc.signs() == {}


@pytest.mark.parametrize(("name", "text", "package"), [
    ("etc/crontab", CRONTAB + "0 3 * * * root /usr/local/bin/backup\n", "cron"),
    ("etc/cron.yearly/mine", "x", "cron"), ("etc/cron.d/mine", "x", "cron"), ("etc/cron.hourly/mine", "x", "cron"),
    ("var/spool/cron/crontabs/anna", "x", "cron"),
    ("etc/ppp/chap-secrets", "anna * password *\n", "ppp"), ("etc/ppp/pap-secrets", "anna * password *\n", "ppp"),
    ("etc/ppp/peers/provider", "noauth\nplugin rp-pppoe.so eth0\n", "ppp"), ("etc/ppp/peers/work", "x", "ppp"),
])
def test_jobs_and_dial_up_accounts_are_seen(pc, name, text, package):
    pc.write(name, text)
    assert list(pc.signs()) == [package]


def test_a_link_in_a_cron_directory_is_a_job(pc):
    (pc.root / "etc/cron.weekly").mkdir()
    (pc.root / "etc/cron.weekly/mine").symlink_to("/opt/mine")
    assert list(pc.signs()) == ["cron"]


PANEL = '<property name="plugin-9" type="string" value="xfce4-timer-plugin"/>\n'
XFCONF = "home/anna/.config/xfce4/xfconf/xfce-perchannel-xml"


def test_settings_and_history_are_read_as_their_owner(pc):
    pc.write(f"{XFCONF}/xfce4-panel.xml", PANEL)
    pc.write("home/anna/.zsh_history", ": 1:0;sudo crontab -e\n")
    assert pc.signs() == {"cron": "crontab was used in a terminal", "xfce4-timer-plugin": "it is in a panel"}
    assert set((pc.root / "asked").read_text().split()) == {"anna"}
    # every read of a home directory goes through own_files
    text = MIGRATE.read_text()
    assert not re.search(r"(?m)^[^#]*\b(cat|grep|config|find)\b[^#\n]*(\$h\b|\$home\b)", text)


@pytest.mark.parametrize("target", ["/proc", "elsewhere"])
def test_links_in_a_home_directory_are_not_followed(pc, target):
    if target == "elsewhere":
        pc.write("elsewhere/xfconf/xfce-perchannel-xml/xfce4-panel.xml", PANEL)
        target = str(pc.root / target)
    (pc.home / ".config").mkdir()
    (pc.home / ".config/xfce4").symlink_to(target)
    pc.write("history", "crontab -e\n")
    (pc.home / ".bash_history").symlink_to(pc.root / "history")
    start = time.monotonic()
    assert pc.signs() == {} and time.monotonic() - start < 15


def test_pipes_and_huge_files_in_a_home_directory_do_not_stop_the_update(pc):
    (pc.root / XFCONF).mkdir(parents=True)
    os.mkfifo(pc.root / XFCONF / "xfce4-panel.xml")
    os.mkfifo(pc.home / ".zsh_history")
    pc.write(f"{XFCONF}/big.xml", PANEL + " " * (2 << 20))
    start = time.monotonic()
    assert pc.signs() == {} and time.monotonic() - start < 15


def test_reading_a_home_directory_has_a_time_limit(pc):
    text = pc.script.read_text()
    assert "SECONDS_EACH=20" in text
    text = text.replace("SECONDS_EACH=20", "SECONDS_EACH=1").replace("TYPED='find", "TYPED='sleep 60; find", 1)
    pc.script.write_text(text.replace('HOME=' + str(pc.root) + '/root bash -c "$TYPED"', "true"))
    start = time.monotonic()
    r = pc.run("wanted")
    assert time.monotonic() - start < 15 and "not all settings of anna could be read" in r.stderr


# ------------------------------------------------------------------------------ package sources of Debian
def release(pc: Machine, name: str, origin: str) -> None:
    pc.write(f"var/lib/apt/lists/{name}", f"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nOrigin: {origin}\nSuite: x\n")


OWN = "[signed-by=/usr/share/keyrings/debian-archive-keyring.gpg]"


@pytest.mark.parametrize(("text", "needed"), [
    ("deb https://deb.debian.org/debian trixie main\n", True),
    ("# deb https://deb.debian.org/debian trixie main\n", False),
    (f"deb {OWN} https://deb.debian.org/debian trixie main\n", False),
    # an entry with a key of its own says nothing about the one beside it
    (f"deb {OWN} https://deb.debian.org/debian trixie main\ndeb https://deb.debian.org/debian sid main\n", True),
    ("deb https://ftp.example.net/pub/linux trixie-backports main\n", True),
    ("deb [arch=amd64 signed-by=@KEYS@/debian-archive-trixie-stable.asc] https://m.example.net/x trixie main\n", True),
    ("deb https://mirror.example.net/pool/one blue main\n", True),              # its Release file says Debian
    ("deb https://download.example.com/linux/debian trixie stable\n", False),     # and this one does not
])
@pytest.mark.parametrize("style", ["list", "sources"])
def test_which_source_needs_the_keys_of_debian(pc, text, needed, style):
    release(pc, "mirror.example.net_pool_one_dists_blue_InRelease", "Debian")
    release(pc, "download.example.com_linux_debian_dists_trixie_InRelease", "Somebody")
    keys = pc.root / "etc/apt/trusted.gpg.d"
    text = text.replace("@KEYS@", str(keys))
    if style == "list":
        pc.write("etc/apt/sources.list.d/x.list", text)
    else:
        stanzas = []
        for line in text.splitlines():
            m = re.fullmatch(r"(# )?deb (?:\[(?:arch=\S+ )?signed-by=(\S+)\] )?(\S+) (\S+) (\S+)", line)
            stanzas.append(f"Types: deb\nURIs: {m[3]}\nSuites:\n {m[4]}\nComponents: {m[5]}\n"
                           + (f"Signed-By: {m[2]}\n" if m[2] else "") + ("Enabled: no\n" if m[1] else ""))
        pc.write("etc/apt/sources.list.d/x.sources", "\n".join(stanzas))
    said = pc.run("settings").stdout
    assert said.startswith("debian-archive-keys: needed by https://") is needed and bool(said) is needed


def test_a_fingerprint_is_no_key(pc):
    pc.write("etc/apt/sources.list.d/x.sources", "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: trixie\n"
             "Components: main\nSigned-By: 0123456789ABCDEF0123456789ABCDEF01234567\n")
    assert pc.run("settings").stdout
    pc.write("etc/apt/sources.list.d/x.sources", "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: trixie\n"
             "Components: main\nSigned-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n abc\n -----END PGP PUBLIC KEY BLOCK-----\n")
    assert not pc.run("settings").stdout


def test_32_bit_programs_are_told(pc):
    pc.write("foreign", "i386\n")
    assert pc.run("settings").stdout == "ia32-emulation: packages of another architecture are allowed: i386\n"


@pytest.mark.parametrize(("text", "left"), [(APT_FILE, []), (APT_FILE + "# mine\n", ["50apt-file.conf.disabled"])])
def test_the_setting_of_apt_file_does_not_stay_in_force(pc, text, left):
    f = pc.write("etc/apt/apt.conf.d/50apt-file.conf", text)
    program = pc.write("usr/bin/apt-file", "")
    program.chmod(0o755)
    pc.run("after-removal")
    assert f.exists()                   # apt-file stayed
    program.unlink()
    for _ in range(2):
        pc.run("after-removal")
        assert [p.name for p in f.parent.iterdir()] == left
