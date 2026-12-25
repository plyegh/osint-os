"""Update bundle: the migration of the current release still fits the build hooks, and which changes of the
external tools an installed system can take without a new ISO."""
import gzip
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
VERSION = (REPO / "VERSION").read_text().strip()
MIG = REPO / "installer/update/migrations" / VERSION
INPUTS = ["os/overlay/hooks", "os/build.sh", "os/live-build-config.lock",
          "os/overlay/includes.installer", "os/kali-config"]

needs_migration = pytest.mark.skipif(not MIG.is_dir(), reason=f"{VERSION} has no migration")


@needs_migration
def test_migration_was_reviewed_for_these_build_inputs():
    """Same value as in installer/build-update.sh. Fails when a hook changes after migrate.sh was written."""
    tree = subprocess.run(["git", "-C", str(REPO), "ls-tree", "-r", "HEAD", "--", *INPUTS],
                          capture_output=True, check=True).stdout
    assert (MIG / "reviewed").read_text().strip() == hashlib.sha256(tree).hexdigest()


@needs_migration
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


# ------------------------------------------------------------------------------ external tools
def only_removals(old: Path, new: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", str(REPO / "installer/update/only-removals.py"), str(old),
                           str(new)], capture_output=True, text=True, check=False)


@pytest.fixture
def pair(tmp_path) -> tuple[Path, Path]:
    for n in ("old", "new"):
        (tmp_path / n).mkdir()
        shutil.copy(REPO / "installer/tools.lock.json", tmp_path / n)
        shutil.copytree(REPO / "installer/locks", tmp_path / n / "locks")
    return tmp_path / "old", tmp_path / "new"


def without(lock: str, name: str) -> str:
    return re.sub(rf"(?m)^{name}==.*\n(?:    .*\n)+", "", lock)


def test_a_tool_lock_may_only_lose_packages(pair):
    old, new = pair
    lock = new / "locks/maigret.txt"
    assert only_removals(old, new).stdout.strip() == ""
    text = lock.read_text()
    lock.write_text(without(text, "tzdata"))
    assert lock.read_text() != text
    r = only_removals(old, new)
    assert (r.returncode, r.stdout.strip()) == (0, "maigret")
    r = only_removals(new, old)                                 # the other way round: something to download
    assert r.returncode == 1 and "tzdata" in r.stderr
    lock.write_text(re.sub(r"(?m)^yarl==\S+", "yarl==99.0", text))
    assert only_removals(old, new).returncode == 1
    first = re.search(r"sha256:([0-9a-f]{64})", text)[1]
    lock.write_text(text.replace(first, "0" * 64, 1))           # same version, another file
    assert only_removals(old, new).returncode == 1


@pytest.mark.parametrize(("field", "value", "allowed"), [
    ("omitted", ["x"], True), ("version", "9.9", False), ("entrypoints", ["sh"], False),
    ("shim", "x.py", False)])
def test_an_entry_may_not_install_something_else(pair, field, value, allowed):
    old, new = pair
    data = json.loads((new / "tools.lock.json").read_text())
    data["tools"][0][field] = value
    (new / "tools.lock.json").write_text(json.dumps(data))
    assert (only_removals(old, new).returncode == 0) is allowed


def test_maigret_comes_without_a_web_server_and_report_packages():
    pins = set(re.findall(r"(?m)^([a-z0-9._-]+)==", (REPO / "installer/locks/maigret.txt").read_text()))
    assert "maigret" in pins
    assert not pins & {"flask", "werkzeug", "asgiref", "uvicorn", "pyvis", "networkx", "reportlab", "pillow",
                       "xhtml2pdf", "ipython", "jsonpickle", "lxml", "html5lib", "soupsieve"}
