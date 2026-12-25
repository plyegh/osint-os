"""Update bundle: the migration of the current release still fits the build hooks, and which changes of the
external tools an installed system can take without a new ISO."""
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from update_harness import APPLY, NEW, OLD, System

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


# --------------------------------------------------------------------------- apply.sh, broken at every step
VERSION_CHECK = "osint --version"   # the last one but one


@pytest.fixture(scope="module")
def good(tmp_path_factory) -> dict:
    """What an update without a fault runs and leaves."""
    s = System(tmp_path_factory.mktemp("good") / "s")
    r = s.run()
    assert (r.returncode, s.app(), s.backup.exists()) == (0, NEW, False), r.stdout
    steps = [(n, relative(line, s)) for n, line in s.steps()]
    first = next(i for i, (_, line) in enumerate(steps) if line.startswith("install -d -m 0700"))
    end = steps.index((1, "rm -f -- @/root/var/lib/osint-os/update-backup/complete"))
    return {"steps": steps, "first": first, "end": end, "state": whole_new(s)}


def relative(line: str, s: System) -> str:
    return line.replace(str(s.base), "@")


def whole_new(s: System) -> dict:
    state = s.state(exact=False)
    del state["var/lib/packages"]       # old packages go after the point of no return, or later
    return state


def every(tmp_path: Path, cases: list, check) -> None:
    """check(system, *case) for each case, each with a fresh system. It returns what is wrong, or None."""
    def one(i: int):
        s = System(tmp_path / str(i))
        said = check(s, *cases[i])
        shutil.rmtree(s.base)
        return said and f"{cases[i]}: {said}"
    assert cases
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        bad = [x for x in pool.map(one, range(len(cases))) if x]
    assert not bad, f"{len(bad)} of {len(cases)}\n" + "\n".join(bad[:10])


def once(steps: list) -> list:
    """Without the repetitions: of the saved files only one that is there and one that is not."""
    many = re.compile(r"cp -a --parents|.*\.osint-restore|(?:dirname|mkdir -p --) @/root/(?:etc|usr|var)")
    return [x for x in steps if not many.match(x[1]) or "/kept.conf" in x[1] or x[1].endswith("/files/")
            and "BUILDINFO" in x[1]]


def wrong(s: System, old: dict, new: dict, said: str, *, waiting: bool = False) -> str | None:
    """None if the old system is there, byte for byte, or the new one. "waiting": or a complete backup, from
    which the next run makes the old system."""
    if s.recoverable:
        if not waiting:
            return f"interrupted state left behind, app {s.app()!r}"
        r = s.run(stop=True)
        if s.recoverable or s.state() != old:
            return f"not recovered, app {s.app()!r}: {r.stdout[-300:]}"
        return None
    now = s.state()
    if "these new packages stay installed: new-tool" in said:
        now["var/lib/packages"] = old["var/lib/packages"]
    if now == old or whole_new(s) == new:
        return None
    return f"neither the old nor the new version is whole, app {s.app()!r}"


@pytest.mark.parametrize("mode", ["fail", "late", "signal", "cut"])
def test_whatever_breaks_one_version_is_whole(tmp_path, good, mode):
    """fail: the command does nothing and fails. late: it does its work and fails. cut: power cut before it.
    signal: Ctrl-C (all processes) or kill (only the script)."""
    def check(s: System, i: int, n: int, line: str):
        old = s.state()
        kind = ("int", "term")[i % 2] if mode == "signal" else mode
        r = s.run((kind, n, line.replace("@", str(s.base))))
        if not s.hit:
            return "the fault was not reached"
        done = whole_new(s) == good["state"]
        if not done and (i > good["end"] or r.returncode == 0):
            return f"success, or past the point of no return, but not the new version: {r.stdout[-300:]}"
        if done and i < good["end"] and r.returncode != 0 and not s.recoverable:
            return "an error, but the old version is not back"
        return wrong(s, old, good["state"], r.stdout, waiting=mode == "cut")
    first = 0 if mode == "fail" else good["first"]
    few = set(once(good["steps"]))
    every(tmp_path, [(i, *x) for i, x in enumerate(good["steps"]) if i >= first and x in few], check)


@pytest.mark.parametrize("mode", ["fail", "cut"])
@pytest.mark.parametrize("start", ["error", "power cut"])
def test_whatever_breaks_the_way_back(tmp_path, good, start, mode):
    """Two faults: the update fails at its end, and then one command of putting the old version back."""
    def begin(s: System) -> tuple:
        return ("fail" if start == "error" else "cut", 1, VERSION_CHECK)

    s = System(tmp_path / "probe")
    s.run(begin(s))
    if start == "power cut":
        s.run(stop=True)
    steps = [(n, relative(line, s)) for n, line in s.steps()]
    a = steps.index((1, "cat @/root/var/lib/osint-os/update-backup/version"))
    steps = steps[a:-1] if start == "power cut" else steps[a:]      # not the "dpkg --audit" that stops it

    def check(s: System, n: int, line: str):
        old = s.state()
        fault = (mode, n, line.replace("@", str(s.base)))
        if start == "error":
            r = s.run(begin(s), fault)
        else:
            s.run(begin(s))
            r = s.run(fault, stop=True)
        if not s.hit:
            return "the fault was not reached"
        if mode == "fail" and not s.app():
            return "no app after the failed way back"
        return wrong(s, old, {}, r.stdout, waiting=True)
    every(tmp_path, once(steps), check)


def test_disk_full(tmp_path, good):
    """From some command on nothing can be copied any more, also not on the way back."""
    def check(s: System, n: int, line: str):
        old = s.state()
        r = s.run(("full", 1, line.replace("@", str(s.base))), ("fail", 1, VERSION_CHECK))
        return f"app {s.app()!r}" if s.app() != OLD else wrong(s, old, {}, r.stdout, waiting=True)
    during = good["steps"][good["first"]:good["end"]]
    every(tmp_path, [step for step in once(during) if step[1] != VERSION_CHECK][::3], check)


def test_a_failure_inside_a_command_substitution(tmp_path):
    """With "set -E" the way back ran inside $(osint --version), and then again without a backup."""
    s = System(tmp_path / "s")
    old = s.state()
    r = s.run(("fail", 1, VERSION_CHECK))
    assert r.returncode == 1 and r.stdout.count("FAILED") == 1 and f"{OLD} is back" in r.stdout
    assert s.state() == old and not s.backup.exists()
    text = re.sub(r"(?m)^\s*#.*", "", APPLY.read_text())
    assert not re.search(r"\bset -\w*E|\bERR\b", text)


def test_nothing_is_touched_without_a_complete_backup(tmp_path):
    s = System(tmp_path / "s")
    old = s.state()
    script = (s.bundle / "apply.sh").read_text()
    functions = script[script.index("put_back() {"):script.index("dpkg_names() {")]
    assert "restore() {" in functions
    for name in ("complete", "version", "list", "packages"):
        (s.backup / "venv").mkdir(parents=True)
        for f in {"complete", "version", "list", "packages"} - {name}:
            (s.backup / f).write_text("x\n")
        script = f'BACKUP="{s.backup}" VENV="{s.root}/opt/osint-os/venv"\n{functions}\nrestore'
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
        assert r.returncode == 1 and "nothing was touched" in r.stderr
        shutil.rmtree(s.backup)
        assert s.state() == old


OK = "maigret 1 requires flask, which is not installed.\n"


@pytest.mark.parametrize(("said", "fine"), [
    (OK + "maigret 1 has requirement attrs<24,>=2, but you have attrs 26.1.\n", True),
    (OK + "maigret 1 requires yarl, which is not installed.\n", False),
    ("maigret 1 requires flask-x, which is not installed.\n", False),
    ("maigret 1 has requirement yarl<2, but you have yarl 3.\n", False),
    ("Traceback (most recent call last):\n", False),
])
def test_a_tool_that_lost_a_package_it_needs_stops_the_update(tmp_path, said, fine):
    s = System(tmp_path / "s")
    old = s.state()
    (s.home / "check").write_text(said)
    r = s.run()
    assert (r.returncode == 0) is fine, r.stdout
    assert fine or (s.state() == old and "pip check failed" in r.stdout)


def test_a_new_python_version_stops_the_update(tmp_path):
    for line, fine in (("Inst python3-minimal [3.13.5-1] (3.14.0-1 Kali:x [amd64])", False),
                       ("Inst python3-minimal [3.13.5-1] (3.13.9-1 Kali:x [amd64])", True)):
        s = System(tmp_path / str(fine))
        old = s.state()
        (s.home / "also").write_text(line + "\n")
        r = s.run()
        assert (r.returncode == 0) is fine, r.stdout
        assert fine or (s.state() == old and "3.13 3.14" in r.stdout)
