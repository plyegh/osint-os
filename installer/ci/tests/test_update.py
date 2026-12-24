"""Update bundle: the migration of the current release still fits the build hooks."""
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
    """The one list that hook 0905, the final assert and the self-test read. "never shipped" names have no migration."""
    text = (REPO / "os/overlay/includes.chroot/usr/lib/osint-os/removed-packages.txt").read_text()
    left_out = set(re.findall(r"^(?:forbid|image) (\S+)$", text, re.M))
    gone = {m for f in MIG.parent.glob("*/remove.txt")
            for m in re.findall(r"^(?:remove|orphan) (\S+)$", f.read_text(), re.M)}
    assert left_out - gone <= {"amass", "subfinder", "dnsx", "exim4-base", "exim4-daemon-light"}
    now = set(re.findall(r"^remove (\S+)$", (MIG / "remove.txt").read_text(), re.M))
    assert now <= left_out | {"kali-linux-core", "kali-system-core", "kali-desktop-xfce", "kali-desktop-core"}
