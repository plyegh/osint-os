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


def test_remove_list_is_the_one_of_the_package_hook():
    hook = (REPO / "os/overlay/hooks/0905-osint-packages.hook.chroot").read_text()
    names = set()
    for var in ("METAS", "UNNEEDED"):
        names |= set(re.search(rf'^{var}="([^"]*)"', hook, re.M).group(1).split())
    listed = set(re.findall(r"^remove (\S+)$", (MIG / "remove.txt").read_text(), re.M))
    assert listed == names
