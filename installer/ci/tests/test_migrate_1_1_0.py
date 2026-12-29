"""installer/update/migrations/1.1.0/migrate.sh on made-up systems (role 9). Offline, no root: the real script with its
paths in a temporary directory, and stand-ins for systemctl, pkill and udevadm."""
# ruff: noqa: E501 - lists of paths, command lines
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
MIGRATE = REPO / "installer/update/migrations/1.1.0/migrate.sh"
HOOK = REPO / "os/overlay/hooks/0930-osint-accounts.hook.chroot"
CHROOT = REPO / "os/overlay/includes.chroot"
# apply.sh takes no other paths from "files"
PATH_FORM = re.compile(r"^(etc|usr|var/lib/osint-os)/[A-Za-z0-9._/@+-]+$")


class Machine:
    def __init__(self, base: Path):
        self.root, self.bin, self.log = base / "root", base / "bin", base / "log"
        (self.root / "etc/systemd/system").mkdir(parents=True)
        self.bin.mkdir()
        self.enabled = False
        text = MIGRATE.read_text()
        text = re.sub(r"(?<![\w}*])/(?=etc/)", f"{self.root}/", text)
        text = text.replace('"/$f"', f'"{self.root}/$f"').replace("${f#/}", f"${{f#{self.root}/}}")
        self.script = base / "migrate.sh"
        self.script.write_text(text)

    def run(self, phase: str) -> str:
        for name in ("systemctl", "pkill", "udevadm"):
            (self.bin / name).write_text(f'#!/bin/bash\necho "{name} $*" >>"{self.log}"\n'
                                         f'[ "$1" != is-enabled ] || exit {0 if self.enabled else 1}\nexit 1\n')
            (self.bin / name).chmod(0o755)
        r = subprocess.run(["bash", str(self.script), phase], env={"PATH": f"{self.bin}:/usr/bin:/bin"}, capture_output=True,
                           text=True, check=False, timeout=60)
        assert r.returncode == 0, r.stderr
        return r.stdout

    def tree(self) -> dict[str, str]:
        return {str(p.relative_to(self.root)): str(p.readlink()) if p.is_symlink() else "file"
                for p in self.root.rglob("*") if p.is_symlink() or p.is_file()}


START = re.search(r"START=\((.*?)\)", MIGRATE.read_text(), re.DOTALL)[1].split()
MASKS = re.search(r"MASKS=\((.*?)\)", MIGRATE.read_text(), re.DOTALL)[1].split()


@pytest.fixture(params=["new", "by hand"])
def machine(tmp_path, request):
    m = Machine(tmp_path)
    if request.param == "by hand":
        for f in START:
            (m.root / f).parent.mkdir(parents=True, exist_ok=True)
            (m.root / f).write_text("x")
        links = ("etc/rc2.d/S01spice-vdagent", "etc/rc0.d/K01spice-vdagent", "etc/systemd/system/sockets.target.wants/spice-vdagentd.socket")
        for f in links:
            (m.root / f).parent.mkdir(parents=True, exist_ok=True)
            (m.root / f).symlink_to("../x")
        (m.root / "etc/rc2.d/S01other").symlink_to("../init.d/other")
    return m


def test_ends_off_and_says_what_it_changes(machine):
    before = machine.tree()
    named = machine.run("files").splitlines()
    assert all(PATH_FORM.match(f) for f in named)
    machine.run("apply")
    after = machine.tree()
    assert {f: after.get(f) for f in MASKS} == dict.fromkeys(MASKS, "/dev/null")
    assert set(after) - set(MASKS) == set(before) & {"etc/rc2.d/S01other"}
    assert {f for f in before | after if before.get(f) != after.get(f)} <= set(named)
    log = machine.log.read_text()
    assert "pkill -x spice-vdagent\n" in log and "daemon-reload" in log
    machine.run("apply")                    # again: the same
    assert machine.tree() == after
    machine.run("undo")


def test_a_second_run_leaves_the_choice_of_the_user(machine):
    machine.enabled = True
    machine.run("apply")
    assert "pkill" not in machine.log.read_text()


def test_the_lists_are_the_same_everywhere():
    """Image, update, self-test and dpkg."""
    hook = HOOK.read_text()
    check = (CHROOT / "usr/lib/osint-os/selftest/checks.d/80-privacy.sh").read_text()
    final = (REPO / "os/overlay/hooks/zz-osint-final-assert.hook.chroot").read_text()
    dpkg = [line.split("=", 1)[1] for line in (CHROOT / "etc/dpkg/dpkg.cfg.d/osint-os").read_text().splitlines()
            if line.startswith("path-exclude=")]
    for f in START:
        assert f"/{f}" in hook, f
        assert any(Path(f"/{f}").match(p) for p in dpkg), f
        # units are masked in /etc: that is checked instead
        assert f"/{f}" in check or f.startswith(("usr/lib/systemd/system/", "usr/lib/systemd/user/spice")), f
    for f in MASKS:
        unit = f.removeprefix("etc/systemd/")
        assert unit in hook and unit in check and unit in final, f
