"""Offline tests of our own name and look (HARDENING #73): the script `brand` on a made-up system, and the check of the
ISO listing. The script is the real one; its paths point into a temporary directory and dpkg-divert is a stand-in."""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).parents[2]
CHROOT = REPO / "os/overlay/includes.chroot"
LIST = CHROOT / "etc/dpkg/dpkg.cfg.d/osint-brand"
KALI = 'PRETTY_NAME="Kali GNU/Linux Rolling"\nNAME="Kali GNU/Linux"\nVERSION_ID="2026.4"\nID=kali\n'
# dpkg-divert --truename /x | --local --no-rename --divert /x.kali-dist --add /x
DIVERT = """#!/bin/sh
db='{root}/diversions'; touch "$db"
if [ "$1" = --truename ]; then
	if grep -qxF "$2" "$db"; then echo "$2.kali-dist"; else echo "$2"; fi
else for a in "$@"; do last="$a"; done; echo "$last" >>"$db"; fi
"""


@pytest.fixture
def machine(tmp_path):
    root = tmp_path / "root"
    def write(name, text="x"):
        f = root / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    write("usr/lib/os-release", KALI)
    write("etc/os-release", KALI + "IMAGE_ID=live\n")
    write("etc/issue", "Kali GNU/Linux Rolling \\n \\l\n")
    write("etc/issue.net", "Kali GNU/Linux Rolling\n")
    write("etc/motd", "\nThe programs included with the Kali GNU/Linux system are free software;\n")
    write("usr/share/osint-os/BUILDINFO", "app_version=1.2.3\n")
    for f in ("wallpaper.png", "avatar.png", "logo-256.png", "logo-mark.svg"):
        write(f"usr/share/osint-os/branding/{f}", f"our {f}")
    for f in ("usr/share/grub/themes/osint-os/theme.txt", "usr/share/plymouth/themes/osint-os/osint-os.script"):
        write(f, (CHROOT / f).read_text())
    for f in ("usr/share/backgrounds/kali/kali-new-16x9.jpg", "usr/share/images/kali-logos/logo.svg",
              "usr/share/icons/Flat-Remix-Blue-Dark/apps/scalable/kali-panel-menu.svg",
              "usr/share/themes/Kali-Dark/gtk-3.0/assets/kali-headerbar-logo@2.png",
              "usr/share/grub/themes/kali/grub-16x9.png", "boot/grub/themes/kali/grub-16x9.png"):
        write(f, "dragon")
    for f in ("usr/share/kali-themes/face-root.svg", "root/.face"):
        write(f, "red dragon")
    write("usr/share/grub/themes/kali/theme.txt")
    write("usr/share/icons/hicolor/scalable/apps/kali-dnsrecon.svg", "a tool")
    (root / "usr/share/backgrounds/kali-16x9").mkdir()
    (root / "usr/share/backgrounds/kali-16x9/default").symlink_to("kali-new.jpg")
    write("etc/xdg/xfce4/whiskermenu/defaults.rc", "menu-width=570\nbutton-icon=kali-panel-menu\n")
    write("etc/skel/.zshrc", "    prompt_symbol=㉿\n    #prompt_symbol=㉿\n")
    write("root/.zshrc", "prompt_symbol=%\n")
    write("etc/plymouth/plymouthd.conf", "[Daemon]\nTheme=kali\n")
    write("etc/dpkg/dpkg.cfg.d/osint-brand", LIST.read_text())
    text = (CHROOT / "usr/lib/osint-os/brand").read_text()
    assert text.count("\ncd /\n") == 1 and text.count("\nPATH=/usr/sbin") == 1
    text = text.replace("\ncd /\n", f"\ncd '{root}'\n").replace("\nPATH=/usr/sbin", f"\nPATH={tmp_path}/bin:/usr/sbin")
    write("usr/lib/osint-os/brand", text)
    (tmp_path / "bin").mkdir()
    stub = tmp_path / "bin/dpkg-divert"
    stub.write_text(DIVERT.format(root=root))
    stub.chmod(0o755)

    def brand(*args):
        res = subprocess.run(["sh", str(root / "usr/lib/osint-os/brand"), *args], capture_output=True, text=True, timeout=60, check=False)
        assert res.returncode == 0, res.stderr
        return res.stdout.split()
    return root, brand


def files(root):
    return {str(p.relative_to(root)): os.readlink(p) if p.is_symlink() else p.read_bytes()
            for p in root.rglob("*") if p.is_symlink() or p.is_file()}


def test_brand_replaces_name_and_pictures(machine):
    root, brand = machine
    assert len(brand("--pictures")) == 7
    before, listed = files(root), set(brand("--list"))
    brand()
    release = (root / "etc/os-release").read_text()
    assert os.readlink(root / "etc/os-release") == "../usr/lib/os-release"
    for line in ('PRETTY_NAME="OSINT OS 1.2.3"', 'NAME="OSINT OS"', 'VERSION_ID="1.2.3"', "ID=osint-os", 'ID_LIKE="kali debian"',
                 'BUG_REPORT_URL="https://github.com/plyegh/osint-os/issues"'):
        assert line in release.splitlines()
    assert (root / "usr/lib/os-release.kali-dist").read_text() == KALI
    for name in ("etc/issue", "etc/issue.net", "etc/motd"):
        text = (root / name).read_text()
        assert "OSINT OS 1.2.3" in text and "Kali GNU/Linux" not in text
    assert not [f for f, text in files(root).items() if text in (b"dragon", b"red dragon")]
    assert not brand("--pictures")
    assert (root / "root/.face").read_text() == "our avatar.png"
    assert (root / "usr/share/icons/hicolor/scalable/apps/kali-dnsrecon.svg").read_text() == "a tool"
    assert "button-icon=osint-menu" in (root / "etc/xdg/xfce4/whiskermenu/defaults.rc").read_text()
    assert (root / "etc/skel/.zshrc").read_text() == "    prompt_symbol=@\n    #prompt_symbol=㉿\n"
    assert (root / "etc/plymouth/plymouthd.conf").read_text() == "[Daemon]\nTheme=osint-os\n"
    after = files(root)
    # everything below /etc and /usr that changed is in the list that an update saves
    changed = {f for f in before.keys() | after.keys() if before.get(f) != after.get(f)}
    assert {f for f in changed if f.startswith(("etc/", "usr/"))} <= listed
    brand()
    assert files(root) == after


def test_brand_leaves_the_texts_of_the_owner(machine):
    root, brand = machine
    for name in ("etc/issue", "etc/motd"):
        (root / name).write_text("Property of the newsroom\n")
    (root / "root/.face").write_text("me")
    brand()
    assert {(root / f).read_text() for f in ("etc/issue", "etc/motd")} == {"Property of the newsroom\n"}
    assert (root / "root/.face").read_text() == "me"
    assert (root / "root/.zshrc").read_text() == "prompt_symbol=%\n"


def test_names_only(machine):
    root, brand = machine
    brand()
    (root / "usr/share/osint-os/BUILDINFO").write_text("app_version=1.2.4\n")
    before = files(root)
    brand("--names")
    after = files(root)
    assert {f for f in after if before.get(f) != after[f]} == {"usr/lib/os-release", "etc/os-release", "etc/issue", "etc/issue.net", "etc/motd"} - {"etc/os-release"}
    assert 'VERSION_ID="1.2.4"' in (root / "etc/os-release").read_text()


@pytest.mark.parametrize("version", ["", "1.0; reboot", '1"'])
def test_a_bad_version_stops(machine, version):
    root, brand = machine
    (root / "usr/share/osint-os/BUILDINFO").write_text(f"app_version={version}\n")
    with pytest.raises(AssertionError, match="bad app_version"):
        brand("--names")
    assert (root / "usr/lib/os-release").read_text() == KALI


def test_listing_of_the_iso(tmp_path):
    line = "{} 0/0 12 2026-12-27 15:25 {}"
    fine = [line.format("-rw-r--r--", f"/usr/share/doc/p{i}/copyright") for i in range(1000)] + [
        line.format("drwxr-xr-x", "/usr/share/images/kali-logos"),
        line.format("lrwxrwxrwx", "/usr/share/backgrounds/kali-16x9/default -> /usr/share/osint-os/branding/wallpaper.png"),
        line.format("lrwxrwxrwx", "/usr/local/share/icons/hicolor/scalable/apps/kali-menu.svg -> /usr/share/icons/x.svg"),
        line.format("-rw-r--r--", "/usr/share/icons/hicolor/scalable/apps/kali-dnsrecon.svg")]
    def check(*more):
        (tmp_path / "listing").write_text("\n".join([*fine, *more]))
        return subprocess.run([sys.executable, "-I", str(REPO / "verify/checks/check-pictures.py"), str(LIST), str(tmp_path / "listing")],
                              capture_output=True, text=True, timeout=60, check=False)
    assert check().returncode == 0
    for bad in ("/usr/share/icons/Flat-Remix-Red-Dark/apps/scalable/kali-menu.svg", "/usr/share/images/kali-logos/logo.svg",
                "/usr/share/themes/Kali-Dark/gtk-4.0/assets/kali-headerbar-logo.png", "/usr/share/somewhere/kali-dragon-icon.svg"):
        res = check(line.format("-rw-r--r--", bad))
        assert res.returncode == 1 and bad in res.stdout
    (tmp_path / "listing").write_text("")
    assert subprocess.run([sys.executable, "-I", str(REPO / "verify/checks/check-pictures.py"), str(LIST), str(tmp_path / "listing")],
                          capture_output=True, timeout=60, check=False).returncode == 1


def test_version_is_written_once():
    """os-release gets the version from BUILDINFO, which has it from the file VERSION."""
    for f in (CHROOT / "usr/lib/osint-os/brand", REPO / "os/overlay/hooks/0965-osint-brand.hook.chroot"):
        assert not re.search(r"(?<![\d.])[1-9]\d*\.\d+\.\d+", re.sub(r"(?m)^\s*#.*$", "", f.read_text())), f.name


def test_medium_name():
    """The line that live-build writes becomes ours; the form is the one of the pinned live-build."""
    hook = (REPO / "os/overlay/hooks/0980-osint-iso.hook.binary").read_text()
    script = re.search(r"^sed -i -E '(.*)' \.disk/info$", hook, re.MULTILINE)[1]
    line = 'Debian GNU/Linux 1.0.1 "Kali-rolling" - Snapshot amd64 LIVE/INSTALL Binary 20261227-15:25\n'
    out = subprocess.run(["sed", "-E", script], input=line, capture_output=True, text=True, timeout=10, check=True).stdout
    assert out == "OSINT OS 1.0.1 (based on Kali Linux) - amd64 LIVE/INSTALL Binary 20261227-15:25\n"


def test_the_installer_removes_nothing_that_a_hook_added_or_raised(tmp_path):
    """live-build lists raised packages like added ones; an added one that we do not know stops the build."""
    hook = (REPO / "os/overlay/hooks/0980-osint-iso.hook.binary").read_text()
    part = hook[hook.index("# ---- 3."):hook.index("# ---- 4.")]
    (tmp_path / "binary/live").mkdir(parents=True)
    (tmp_path / "chroot.packages.install").write_text("firefox-esr\t153.8.0esr-2\nlibnss3:amd64\t2:3.134-1\n")
    remove = tmp_path / "binary/live/filesystem.packages-remove"
    script = 'set -euo pipefail; die() { echo "$*" >&2; exit 1; }\n' + part
    for names, message in (("firefox-esr\nlibnss3:amd64\nosint-no-ghostscript\n", None), ("firefox-esr\natril\n", "atril")):
        remove.write_text(names)
        r = subprocess.run(["bash", "-c", script], cwd=remove.parents[1], capture_output=True, text=True, timeout=10, check=False)
        assert (r.returncode == 0) == (message is None) and remove.exists() == (message is not None)
        assert message is None or r.stderr.strip() == f"the installer would remove: {message}"
