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
INPUTS = ["os/overlay/hooks", "os/build.sh", "os/live-build-config.lock", "os/ahead-of-kali.lock",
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
            for m in re.findall(r"^(?:remove|orphan|unused|keep) (\S+)$", f.read_text(), re.M)}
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


def test_a_new_tool_of_the_image_travels_in_the_bundle(pair):
    old, new = pair
    data = json.loads((old / "tools.lock.json").read_text())
    data["tools"] = [t for t in data["tools"] if t["name"] != "osint-c2pa"]
    (old / "tools.lock.json").write_text(json.dumps(data))
    assert only_removals(old, new).stdout.split() == ["+osint-c2pa"]
    assert only_removals(new, old).returncode == 1              # a tool may not vanish
    data = json.loads((new / "tools.lock.json").read_text())
    next(t for t in data["tools"] if t["name"] == "osint-c2pa")["preinstalled"] = False
    (new / "tools.lock.json").write_text(json.dumps(data))
    assert only_removals(old, new).returncode == 1


def test_our_own_programs_have_one_source():
    r = subprocess.run([sys.executable, "-I", str(REPO / "installer/tool-shims.py"), str(REPO)],
                       capture_output=True, text=True, check=True)
    shims = dict(line.split() for line in r.stdout.splitlines())
    assert shims["osint-codes.py"] == "tools/osint_os/modules/media/_codes_tool.py"
    assert shims["osint-c2pa.py"] == "tools/osint_os/modules/media/_c2pa_tool.py"
    assert shims["opensquat.py"] == "installer/shims/opensquat.py"
    assert {f"{p.name}" for p in (REPO / "installer/shims").glob("*.py")} <= shims.keys()


def test_packages_of_the_bundle_are_pinned_and_new():
    """debs.txt of every migration: one package per line, without an architecture, from the Kali pool."""
    form = re.compile(r"[0-9a-f]{64} pool/[A-Za-z0-9./+-]+/[a-z0-9.+-]+_[A-Za-z0-9.+~-]+_all\.deb")
    for f in MIG.parent.glob("*/debs.txt"):
        lines = [x for x in f.read_text().splitlines() if x and not x.startswith("#")]
        assert lines and all(form.fullmatch(x) for x in lines)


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
    for name in ("kept-packages", "kept-packages.new"):
        state.pop(f"var/lib/osint-os/{name}", None)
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
    many = re.compile(r"cp -a --parents|.*\.osint-restore|(?:dirname|mkdir -p --) @/root/(?:etc|usr|var)"
                      r"|install -D -m .*/\.osint-new|mv -fT -- .*/\.osint-new|realpath -m")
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
    if "these new packages stay installed: new-" in said:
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
    # up to the "dpkg --audit" that stops it
    steps = steps[a:steps.index((1, "dpkg --audit"))] if start == "power cut" else steps[a:]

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


def names(s: System) -> set[str]:
    return set((s.root / "var/lib/packages").read_text().split())


def test_unused_packages_go_only_where_nobody_wants_them(tmp_path):
    """idle-tool came with an earlier update of ours, which is no wish of the owner."""
    s = System(tmp_path / "s")
    old = names(s)
    r = s.run()
    assert r.returncode == 0, r.stdout
    assert names(s) == old - {"old-tool", "idle-tool"} | {"new-lang", "new-tool"}
    assert "wished-tool: you installed it" in r.stdout and "needed-tool: needed by thing" in r.stdout
    assert "panel-tool: it is in a panel" in r.stdout
    kept = s.root / "var/lib/osint-os/kept-packages"
    said = kept.read_text()
    assert said.splitlines() == ["ia32-emulation: i386", "needed-tool: needed by thing",
                                 "panel-tool: it is in a panel", "wished-tool: you installed it"]
    assert kept.stat().st_mode & 0o777 == 0o644
    # again, as after a power cut before the file was written; what an earlier update kept counts while it is
    # installed
    kept.write_text("mine: older reason\ngone: older reason\nwished-tool: older reason\n")
    assert "already installed; nothing to do" in s.run().stdout
    assert kept.read_text().splitlines() == sorted([*said.splitlines(), "mine: older reason"])


def test_packages_of_the_bundle_are_read_as_root(tmp_path):
    """The bundle lies in a directory only root may enter; apt's own user cannot fetch files from there."""
    s = System(tmp_path / "s")
    assert s.run().returncode == 0
    lines = [line for _, line in s.steps()
             if line.startswith("apt-get") and "new-lang" in line and " -y " in line]
    assert len(lines) == 1 and " APT::Sandbox::User=root install " in lines[0]


def test_only_what_the_release_dropped_is_purged(tmp_path):
    """"purge" deletes files in /etc that somebody changed, and the passwords in /etc/ppp."""
    s = System(tmp_path / "s")
    assert s.run().returncode == 0
    done = [line.split()[-2:] for _, line in s.steps() if line.startswith("apt-get") and " -y " in line]
    done = [x for x in done if x[0] in ("remove", "purge")]
    assert done == [["remove", "idle-tool"], ["purge", "old-tool"]]


@pytest.mark.parametrize(("log", "stays"), [
    ("Commandline: apt install -y vim idle-tool=1.0\n", True),
    ("Commandline: apt-get install ./idle-tool_1_all.deb\n", True),
    ("Commandline: apt install mine\n", True),                       # mine recommends it
    ("Commandline: apt purge idle-tool\n", False),
    ("Commandline: apt full-upgrade\nInstall: idle-tool:amd64 (1, automatic)\n", False),
])
def test_who_asked_for_a_package(tmp_path, log, stays):
    s = System(tmp_path / "s")
    with (s.home / "needs").open("a") as f:
        f.write("mine recommends idle-tool (>= 1), x\n")
    data = f"Start-Date: 2026-01-03  00:00:00\n{log}End-Date: 2026-01-03  00:00:01\n".encode()
    (s.root / "var/log/apt/history.log.1.gz").write_bytes(gzip.compress(data))
    r = s.run()
    assert r.returncode == 0 and ("idle-tool" in names(s)) is stays, r.stdout


def test_a_power_cut_while_a_new_tool_is_installed(tmp_path):
    s = System(tmp_path / "s")
    old = s.state()
    s.run(half=True)
    assert s.recoverable and (s.root / "opt/osint-os/tools/osint-new").is_dir()
    assert (s.root / "usr/local/bin/osint-new.abc123").exists()
    for name in ("osint-os-venv.sha256.abc123", "osint-os-venv.sha256.abc123.links"):
        (s.root / "var/lib/osint-os/manifests" / name).write_text("part")
    s.run(stop=True)
    assert not s.recoverable and s.state() == old
    assert not (s.root / "opt/osint-os/tools/osint-new").exists()
    assert s.run().returncode == 0 and s.app() == NEW


def test_a_power_cut_while_dpkg_unpacks_a_new_package(tmp_path):
    """dpkg then wants the package again and apt refuses every command, also the daily security updates.
    "dpkg --configure -a" does not help."""
    s = System(tmp_path / "s")
    old = s.state()
    s.run(unpacking=True)
    assert s.recoverable and (s.home / "unpacked").read_text() == "new-lang\n"
    r = s.run(stop=True)
    assert "is back and intact" in r.stdout and "stay installed" not in r.stdout
    assert not (s.home / "unpacked").read_text() and s.state() == old
    assert s.run().returncode == 0 and s.app() == NEW


def libraries(s: System) -> set[str]:
    return {p.name for p in (s.root / "opt/osint-os/venv/lib/python3.x/site-packages").glob("*==*")}


def test_libraries_of_the_app_come_with_the_bundle(tmp_path):
    s = System(tmp_path / "s")
    said = s.run(args=("--check",)).stdout
    assert re.search(r"to replace or add, from this bundle:\n  added 1\n  x 2\n", said)
    assert re.search(r"no longer needs, to remove:\n  gone\n", said) and libraries(s) == {"x==1", "gone==1"}
    assert s.run().returncode == 0 and libraries(s) == {"x==2", "added==1"}
    lines = [x for _, x in s.steps() if x.startswith("app-python") and x.endswith("libraries.req")]
    assert len(lines) == 2
    for line in lines:
        assert {"--no-index", "--no-deps", "--require-hashes", "--force-reinstall"} <= set(line.split())
    assert [line for _, line in s.steps() if " compileall " in line][0].endswith("/opt/osint-os/venv/lib")


def test_no_change_of_the_libraries_leaves_them_alone(tmp_path):
    s = System(tmp_path / "s")
    for name in ("libraries.req", "libraries.gone"):
        (s.bundle / name).write_text("")
    lock = "gone==1\nx==1\n"
    (s.bundle / "rootfs/usr/share/osint-os/locks/osint-os.txt").write_text(lock)
    s.seal()
    r = s.run()
    assert r.returncode == 0 and "Python libraries of OSINT OS" not in r.stdout, r.stdout
    assert libraries(s) == {"x==1", "gone==1"}
    assert not [x for _, x in s.steps() if " pip " in x and "libraries.req" in x]


def test_a_library_that_is_missing_afterwards_stops_the_update(tmp_path):
    s = System(tmp_path / "s")
    old = s.state()
    (s.home / "lazy").write_text("")
    r = s.run()
    assert r.returncode == 1 and f"{OLD} is back" in r.stdout and s.state() == old


def test_other_libraries_than_the_bundle_was_built_for(tmp_path):
    s = System(tmp_path / "s")
    (s.root / "usr/share/osint-os/locks/osint-os.txt").write_text("x==0\n")
    old = s.state()
    r = s.run()
    assert r.returncode == 2 and "the installed libraries differ" in r.stdout and s.state() == old


def test_a_package_that_dpkg_wants_again_is_named(tmp_path):
    s = System(tmp_path / "s")
    (s.home / "unpacked").write_text("foreign\n")
    r = s.run()
    assert r.returncode == 2 and "run first: sudo apt-get install --reinstall foreign" in r.stdout


def test_what_somebody_installed_after_a_power_cut_stays(tmp_path):
    """The way back removes the new packages, but only those that the update brought."""
    s = System(tmp_path / "s")
    s.run(("cut", 1, VERSION_CHECK))
    assert s.recoverable and {"new-lang", "new-tool"} <= names(s)
    with (s.root / "var/lib/packages").open("a") as f:
        f.write("my-editor\n")
    s.run(stop=True)
    assert not s.recoverable and "my-editor" in names(s) and not {"new-lang", "new-tool"} & names(s)


def test_only_empty_directories_of_the_update_go(tmp_path):
    s = System(tmp_path / "s")
    r, other = s.root, tmp_path / "other"
    (r / "etc/apparmor.d").mkdir()                              # there before, and empty
    s.run(("cut", 1, VERSION_CHECK))
    shims, listed = r / "usr/lib/osint-os/tool-shims", (s.backup / "new-dirs").read_text().split()
    assert listed == [str(shims)]
    s.run(stop=True)
    assert not s.recoverable and not shims.exists() and (r / "etc/apparmor.d").is_dir()

    s.run(("cut", 1, VERSION_CHECK))
    (shims / "mine").write_text("x")                            # somebody put a file there
    s.run(stop=True)
    assert not s.recoverable and [p.name for p in shims.iterdir()] == ["mine"]
    shutil.rmtree(shims)

    s.run(("cut", 1, VERSION_CHECK))
    shutil.move(shims, other)                                   # somebody put a link there
    (other / "osint-new.py").unlink()
    shims.symlink_to(other)
    s.run(stop=True)
    assert not s.recoverable and shims.is_symlink() and other.is_dir()


def test_no_file_is_empty_for_a_moment(tmp_path, good):
    """"install" deletes the old file and then writes the new one. A power cut then leaves an empty file,
    for example the rules of the firewall. A new name and "mv" leave the old file or the new one."""
    lines = [line for _, line in good["steps"] if re.match(r"install (?!-d ).*@/root/", line)]
    assert len(lines) > 9 and all(line.endswith("/.osint-new") for line in lines)


@pytest.mark.parametrize("change", ["link", "mode"])
def test_modes_and_links_of_the_owner(tmp_path, change):
    """The mode of a link is 777: a file of root that everybody can change."""
    s = System(tmp_path / "s")
    f = s.root / "etc/sudoers.d/osint"
    if change == "link":
        shutil.move(f, tmp_path / "mine")
        f.symlink_to(tmp_path / "mine")
    else:
        f.chmod(0o400)
    assert s.run().returncode == 0
    if change == "link":
        assert f.is_symlink() and (tmp_path / "mine").read_text() == "old\n"
        f = f.with_name("osint.dpkg-dist")
    assert f.read_text() == "new\n" and f.stat().st_mode & 0o777 == (0o440 if change == "link" else 0o400)


def test_packages_on_hold(tmp_path):
    """dpkg calls a held package "hi", not "ii"."""
    s = System(tmp_path / "s")
    old = s.state()
    (s.home / "held").write_text("old-tool\n")
    r = s.run()
    assert r.returncode == 2 and "sudo apt-mark unhold old-tool" in r.stdout and s.state() == old
    (s.home / "held").write_text("idle-tool\nnew-lang:amd64\nnew-lang\n")
    with (s.root / "var/lib/packages").open("a") as f:
        f.write("new-lang\n")                                   # installed already, and held
    r = s.run()
    assert r.returncode == 0 and "idle-tool" in names(s), r.stdout
    assert "idle-tool: you put it on hold" in r.stdout


@pytest.mark.parametrize(("answer", "said"), [
    ("*itotal*) printf 'I A\\n9 99\\n' ;;", "too many files"),
    ("*avail*) printf 'Avail\\n9999\\n9999\\n' ;;", "but only 9 MB are free"),
])
def test_too_little_space_stops_the_update(tmp_path, answer, said):
    s = System(tmp_path / "s")
    old = s.state()
    df = s.home / "bin/df"
    text = df.read_text()
    df.write_text(text.replace('df) case "$*" in ', f'df) case "$*" in {answer} '))
    assert df.read_text() != text
    r = s.run()
    assert r.returncode == 2 and said in r.stdout and s.state() == old


def test_osint_studio_opened_during_the_checks(tmp_path):
    s = System(tmp_path / "s")
    old = s.state()
    s.run(args=("--check",))
    assert not [x for x in s.steps() if x[1].startswith("install -")] and s.state() == old
    studio = s.home / "bin/pgrep"
    studio.write_text(f"#!/bin/bash\n[ -e {s.home}/asked ] || {{ : > {s.home}/asked; exit 1; }}\n")
    r = s.run()
    assert r.returncode == 2 and "close OSINT Studio" in r.stdout and s.state() == old


def test_it_says_what_happens_and_what_to_do_next(tmp_path):
    s = System(tmp_path / "s")
    said = s.run(args=("--check",)).stdout
    assert re.search(r"Space: \d+ MB while it runs, \d+ MB are free", said) and "Time: a few minutes" in said
    said = s.run(args=("--check",), lang="ko_KR.UTF-8").stdout
    assert re.search(r"공간: .*\d+ MB", said) and "시간:" in said and "Time:" not in said
    # killed after the point of no return: the next run finishes and says the same as an update in one go
    kept = s.root / "var/lib/osint-os/kept-packages"
    s.run(("cut", 1, f"mv -fT -- {kept}.new {kept}"))
    assert s.app() == NEW and "old-tool" in names(s) and not s.recoverable
    r = s.run()
    assert r.returncode == 0 and "old-tool" not in names(s) and "Restart the computer now" in r.stdout
    r = s.run()
    assert "nothing to do" in r.stdout and "Restart" not in r.stdout


def test_a_package_that_is_free_only_after_a_step(tmp_path):
    """The list before the start already says that it goes ("frees" in remove.txt)."""
    s = System(tmp_path / "s")
    (s.home / "frees").write_text("")
    with (s.bundle / "remove.txt").open("a") as f:
        f.write("frees thing\n")
    s.seal()
    r = s.run()
    assert r.returncode == 0 and "needed-tool: needed by" not in r.stdout, r.stdout
    assert "needed-tool" not in names(s) and "thing" in names(s)


def test_a_package_of_the_bundle_may_not_change_others(tmp_path):
    s = System(tmp_path / "s")
    old = s.state()
    (s.home / "also-deb").write_text("Inst libc6 [1] (2 Kali)\n")
    r = s.run()
    assert r.returncode == 2 and "would change others: libc6" in r.stdout and s.state() == old


@pytest.mark.parametrize("path", ["opt/osint-os/tools/osint-new", "usr/local/bin/osint-new"])
def test_something_else_with_the_name_of_a_new_tool_stops_the_update(tmp_path, path):
    s = System(tmp_path / "s")
    (s.root / path).mkdir()
    old = s.state()
    r = s.run()
    assert r.returncode == 2 and "exists already" in r.stdout and s.state() == old


def test_a_removal_that_was_killed_is_finished(tmp_path):
    """dpkg --audit still complains about a half-removed package after "dpkg --configure -a"."""
    s = System(tmp_path / "s")
    assert s.run().returncode == 0
    for name, code in (("idle-tool", 0), ("foreign", 2)):
        (s.home / "killed").write_text(name + "\n")
        r = s.run()
        assert r.returncode == code, r.stdout
        assert ("nothing to do" if code == 0 else "run first: sudo dpkg --configure -a") in r.stdout
