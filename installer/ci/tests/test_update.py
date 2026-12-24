"""Update bundle: the migration of the current release still fits the build hooks."""
import gzip
import hashlib
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
VERSION = (REPO / "VERSION").read_text().strip()
MIG = REPO / "installer/update/migrations" / VERSION
INPUTS = ["os/overlay/hooks", "os/build.sh", "os/live-build-config.lock",
          "os/overlay/includes.installer", "os/kali-config"]

pytestmark = pytest.mark.skipif(not MIG.is_dir(), reason=f"{VERSION} has no migration")


def test_migration_was_reviewed_for_these_build_inputs():
    """Same value as in installer/build-update.sh. Fails when a hook changes after migrate.sh was written."""
    tree = subprocess.run(["git", "-C", str(REPO), "ls-tree", "-r", "HEAD", "--", *INPUTS],
                          capture_output=True, check=True).stdout
    assert (MIG / "reviewed").read_text().strip() == hashlib.sha256(tree).hexdigest()


def test_removed_packages_are_in_a_migration():
    """The one list that hook 0905, the final assert and the self-test read.

    "never shipped" names have no migration."""
    text = (REPO / "os/overlay/includes.chroot/usr/lib/osint-os/removed-packages.txt").read_text()
    left_out = set(re.findall(r"^(?:forbid|image) (\S+)$", text, re.M))
    gone = {m for f in MIG.parent.glob("*/remove.txt")
            for m in re.findall(r"^(?:remove|orphan) (\S+)$", f.read_text(), re.M)}
    assert left_out - gone <= {"amass", "subfinder", "dnsx", "exim4-base", "exim4-daemon-light"}
    now = set(re.findall(r"^remove (\S+)$", (MIG / "remove.txt").read_text(), re.M))
    assert now <= left_out | {"kali-linux-core", "kali-system-core", "kali-desktop-xfce", "kali-desktop-core"}


ASK = """Start-Date: 2026-01-01  00:00:00
Commandline: {}
End-Date: 2026-01-01  00:00:01
"""


def asked_for(tmp_path, name, files):
    """asked_for of migrate.sh, with its own shell options, on a made-up /var/log/apt."""
    logs = tmp_path / "apt"
    logs.mkdir()
    for fname, commands in files.items():
        data = "".join(ASK.format(c) for c in commands).encode()
        (logs / fname).write_bytes(gzip.compress(data) if fname.endswith(".gz") else data)
    script = tmp_path / "migrate.sh"
    text = (MIG.parent / "0.6.0/migrate.sh").read_text()
    assert "set -euo pipefail" in text and "/var/log/apt/" in text
    ask = '\nif asked_for "$2"; then echo yes; else echo no; fi\n'
    script.write_text(text.replace("/var/log/apt/", f"{logs}/") + ask)
    out = subprocess.run(["bash", str(script), "files", name], capture_output=True, text=True, check=True)
    return out.stdout.strip()


LATER = [f"apt install some-package-{i}" for i in range(20000)]
IT = "gnome-system-tools"


@pytest.mark.parametrize("files", [
    {"history.log": [f"apt install {IT}"]},
    # grep -q left here, "not found" (review M4)
    {"history.log": [f"apt-get -y install vim {IT}"] + LATER},
    {"history.log": LATER, "history.log.1.gz": LATER + [f"apt install {IT}=1.0"] + LATER,
     "history.log.2.gz": LATER},
    {"history.log.12.gz": [f"apt reinstall {IT}:amd64"]},
])
def test_a_package_that_the_owner_installed_is_found(tmp_path, files):
    assert asked_for(tmp_path, IT, files) == "yes"


@pytest.mark.parametrize("files", [
    {}, {"history.log": LATER}, {"history.log": [f"apt purge {IT}", f"apt install {IT}-extra lib{IT}"]},
])
def test_a_package_that_nobody_asked_for_is_not_found(tmp_path, files):
    assert asked_for(tmp_path, IT, files) == "no"


def test_no_early_exit_at_the_end_of_a_pipe():
    """With pipefail, "| grep -q" and "| head" after a large output can turn success into failure."""
    fine = {"set-initial-password"}         # printf of one password: written before grep reads
    bad = []
    for top in ("os", "installer", "verify"):
        for f in (REPO / top).rglob("*"):
            if not f.is_file() or f.is_symlink() or "reports" in f.parts or f.name in fine:
                continue
            if f.stat().st_size > 200_000:
                continue
            text = f.read_bytes().decode("utf-8", "replace")
            if not re.match(r"#!.*\bbash\b", text) or not re.search(r"^set -\w*o pipefail", text, re.M):
                continue
            text = re.sub(r"^\s*#.*$", "", text, flags=re.M)
            joined = re.sub(r"\\\n\s*|\|\s*\n\s*", lambda m: "| " if "|" in m[0] else " ", text)
            early = re.finditer(r"[^|\n]\|\s*(?:\w+ )?[ezf]?grep\s+(?:-\w+\s+)*-\w*q.*", joined)
            bad += [f"{f.relative_to(REPO)}: {m[0]}" for m in early]
    assert not bad
