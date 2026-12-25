"""Offline tests of os/overlay/.../open-file: which files of the user a viewer gets to see.

  python3 -m pytest verify/tests

The first part puts a stub in the place of bubblewrap and reads its arguments: works everywhere. The second part
starts real namespaces and is skipped where the machine does not allow them (OSINT_REQUIRE_BWRAP=1: fails)."""
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[2] / "os/overlay/includes.chroot/usr/lib/osint-os/open-file"
STUB = "#!/bin/bash -p\n[ \"${*: -1}\" = /usr/bin/true ] || printf '%s\\0' \"$@\"\n"
PROGRAMS = ("atril", "engrampa", "gcr-viewer", "mousepad", "ristretto")
TWO = {"--ro-bind", "--ro-bind-try", "--bind", "--bind-try", "--dev-bind"}


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home" / "me"
    for d in ("Downloads/sub", "Documents", ".ssh", ".config/osint-os"):
        (h / d).mkdir(parents=True)
    for f in ("Downloads/a.pdf", "Downloads/b.pdf", ".ssh/id", "note.txt"):
        (h / f).write_text(f)
    return h


def case(folder, db=True):
    for d in ("files", "exports", "evidence"):
        (folder / d).mkdir(parents=True)
    (folder / "files/t.pdf").write_text("t")
    (folder / "evidence/e.pdf").write_text("e")
    if db:
        (folder / "case.db").write_text("db")
    return folder


class Box:
    """What bubblewrap was asked for. A later mount hides an earlier one."""

    def __init__(self, argv):
        cut = argv.index("--")
        self.cmd = argv[cut + 1:]
        self.flags = argv[:cut]
        self.mounts = []
        i = 0
        while i < cut:
            if argv[i] in TWO:
                self.mounts.append((argv[i + 2], argv[i + 1], "ro" if argv[i].startswith("--ro") else "rw"))
                i += 2
            elif argv[i] == "--tmpfs":
                self.mounts.append((argv[i + 1], None, "rw"))
                i += 1
            i += 1

    def sources(self, base):
        """Everything under ``base`` of the real system that is mounted, with its mode."""
        base = str(base) + "/"
        return {s[len(base):]: m for _, s, m in self.mounts if s and (s + "/").startswith(base)
                and not s[len(base):].startswith((".config/", ".local/", ".icons", ".themes", ".fonts"))}


def run(home, tmp_path, *args, cwd=None, env=None):
    stub, script = tmp_path / "bwrap", tmp_path / "open-file"
    stub.write_text(STUB)
    stub.chmod(0o755)
    text = SCRIPT.read_text()
    assert text.count("/usr/bin/bwrap") == 1
    script.write_text(text.replace("/usr/bin/bwrap", str(stub)))
    p = subprocess.run(["/bin/bash", "-p", str(script), *map(str, args)], capture_output=True, text=True, timeout=30,
                       cwd=cwd or home, env={"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", **(env or {})})
    return p, Box(p.stdout.split("\0")[:-1]) if p.returncode == 0 else None


def opened(home, tmp_path, *args, **kw):
    p, box = run(home, tmp_path, *args, **kw)
    assert box, p.stderr
    return box


@pytest.mark.parametrize("prog", PROGRAMS)
@pytest.mark.parametrize("cases", [False, True])
def test_nothing_of_the_user_but_the_file(home, tmp_path, prog, cases):
    if cases:
        case(home / "cases/c1")
    box = opened(home, tmp_path, prog, home / "Downloads/a.pdf")
    want = {"engrampa": {"Downloads": "rw"}, "mousepad": {"Downloads/a.pdf": "rw"}}.get(prog, {"Downloads/a.pdf": "ro"})
    assert box.sources(home) == want
    assert box.cmd[0] == f"/usr/bin/{prog}" and box.cmd[-1] == str(home / "Downloads/a.pdf")
    # default deny: the root of the system is never bound, the home directory is an empty one
    assert not {"/", "/home", "/var", "/run", "/tmp", "/media", "/mnt"} & {s for _, s, _ in box.mounts}
    assert (str(home), None, "rw") in box.mounts
    assert {"--unshare-net", "--unshare-pid", "--unshare-user"} <= set(box.flags)
    assert box.flags[-4:] == ["--remount-ro", str(home), "--remount-ro", "/"]


@pytest.mark.parametrize("prog", PROGRAMS)
@pytest.mark.parametrize("where", ["cases/c1", "work/c1"])
def test_case_file_shows_its_case_only(home, tmp_path, prog, where):
    case(home / where, db=where.startswith("work"))
    case((home / where).parent / "c2")
    box = opened(home, tmp_path, prog, home / where / "evidence/e.pdf")
    assert box.sources(home) == {where: "ro", f"{where}/files": "rw", f"{where}/exports": "rw"}
    assert {t for t, s, _ in box.mounts if s and s.startswith(str(home / where))} == {
        "/case/c1", "/case/c1/files", "/case/c1/exports"}
    assert box.cmd[-1] == "/case/c1/evidence/e.pdf"


def test_case_folders_that_are_links_stay_closed(home, tmp_path):
    c = case(home / "cases/c1")
    (c / "files/t.pdf").unlink()
    (c / "files").rmdir()
    (c / "files").symlink_to(home / ".ssh")
    assert opened(home, tmp_path, "atril", c / "evidence/e.pdf").sources(home) == {"cases/c1": "ro", "cases/c1/exports": "rw"}


def test_two_cases_with_one_name(home, tmp_path):
    a, b = case(home / "cases/c1"), case(home / "work/c1")
    box = opened(home, tmp_path, "atril", a / "files/t.pdf", b / "files/t.pdf")
    assert box.cmd[-2:] == ["/case/c1/files/t.pdf", "/case/c1_/files/t.pdf"]


def test_file_beside_the_cases(home, tmp_path):
    case(home / "cases/c1")
    (home / "cases/x.pdf").write_text("x")
    box = opened(home, tmp_path, "atril", home / "cases/x.pdf")
    assert box.sources(home) == {"cases/x.pdf": "ro"} and box.cmd[-1] == "/case/x.pdf"


def test_link_in_downloads_to_a_case(home, tmp_path):
    c = case(home / "cases/c1")
    (home / "Downloads/l.pdf").symlink_to(c / "files/t.pdf")
    assert opened(home, tmp_path, "atril", home / "Downloads/l.pdf").cmd[-1] == "/case/c1/files/t.pdf"


@pytest.mark.parametrize("folder", ["", "cases", "cases/..", ".ssh", ".config/osint-os", "work", "outer"])
def test_folder_that_holds_more_is_refused(home, tmp_path, folder):
    case(home / "cases/c1")
    case(home / "work/c1")
    case(home / "outer/work/c1")
    p, box = run(home, tmp_path, "ristretto", home / folder)
    assert p.returncode == 1 and box is None and "Move the file" in p.stderr
    assert run(home, tmp_path, "engrampa", f"--extract-to={home / folder}", home / "Downloads/a.pdf")[0].returncode == 1


def test_archive_beside_a_case_shows_no_case(home, tmp_path):
    case(home / "work/c1")
    (home / "work/z.zip").write_text("z")
    assert opened(home, tmp_path, "engrampa", home / "work/z.zip").sources(home) == {"work/z.zip": "rw"}
    assert opened(home, tmp_path, "engrampa", home / "note.txt").sources(home) == {"note.txt": "rw"}


def test_a_planted_marker_does_not_open_the_home_directory(home, tmp_path):
    (home / "case.db").write_text("")
    assert opened(home, tmp_path, "atril", home / "Downloads/a.pdf").sources(home) == {"Downloads/a.pdf": "ro"}


def test_a_download_named_like_a_case_opens_nothing_more(home, tmp_path):
    (home / "Downloads/case.db").write_text("")
    assert opened(home, tmp_path, "atril", home / "Downloads/a.pdf").sources(home) == {"Downloads/a.pdf": "ro"}
    case(home / "Downloads", db=True)            # not even an archive that was unpacked right there
    assert opened(home, tmp_path, "atril", home / "Downloads/a.pdf").sources(home) == {"Downloads/a.pdf": "ro"}


def test_a_case_deep_in_a_folder_is_found(home, tmp_path):
    case(home / "work/a/b/c/d/e/f/c1")
    (home / "work/z.zip").write_text("z")
    assert opened(home, tmp_path, "engrampa", home / "work/z.zip").sources(home) == {"work/z.zip": "rw"}


@pytest.mark.parametrize("name", ["-x.pdf", "--help", "--extract-to=x", "a b.pdf", "100%.pdf", "back\\slash.pdf",
                                  "$(id).pdf", "new\nline.pdf", "end\n", "사진.pdf"])
def test_names(home, tmp_path, name):
    d = home / "Downloads"
    (d / name).write_text("x")
    for arg in ([name], ["--", name], [str(d / name)], [(d / name).as_uri()]):
        box = opened(home, tmp_path, "atril", *arg, cwd=d)
        assert box.cmd == ["/usr/bin/atril", str(d / name)]
        assert box.sources(home) == {f"Downloads/{name}": "ro"}


def test_options(home, tmp_path):
    d = home / "Downloads"
    box = opened(home, tmp_path, "engrampa", f"--extract-to={d}/sub", "--extract-here", "--force", d / "a.pdf")
    assert box.cmd == ["/usr/bin/engrampa", f"--extract-to={d}/sub", "--extract-here", "--force", f"{d}/a.pdf"]
    c = case(home / "cases/c1")
    box = opened(home, tmp_path, "engrampa", f"--default-dir={c}/files", "--add", c / "files/t.pdf")
    assert box.cmd[1:] == ["--default-dir=/case/c1/files", "--add", "/case/c1/files/t.pdf"]
    assert opened(home, tmp_path, "atril", "http://example.org/a.pdf").cmd[-1] == "http://example.org/a.pdf"


def test_new_text_file(home, tmp_path):
    box = opened(home, tmp_path, "mousepad", home / "Downloads/new.txt")
    assert box.sources(home) == {"Downloads": "rw"}
    assert run(home, tmp_path, "mousepad", home / "new.txt")[0].returncode == 1


def test_no_file_shows_the_usual_folders_but_no_case(home, tmp_path):
    (home / "다운로드").mkdir()
    (home / ".config/user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="$HOME/다운로드"\nXDG_PICTURES_DIR="$HOME/"\n'
                                                 'XDG_DESKTOP_DIR="$HOME/.ssh"\nXDG_DOCUMENTS_DIR="$HOME/cases"\n')
    case(home / "cases/c1")
    assert opened(home, tmp_path, "mousepad").sources(home) == {"Downloads": "rw", "Documents": "rw", "다운로드": "rw"}
    case(home / "Documents/cases/c1")
    assert opened(home, tmp_path, "atril").sources(home) == {"Downloads": "ro", "다운로드": "ro"}


@pytest.mark.parametrize("env", [{"HOME": "/"}, {"HOME": ""}])
def test_no_home(home, tmp_path, env):
    assert run(home, tmp_path, "atril", home / "Downloads/a.pdf", env=env)[0].returncode == 1


def test_xauthority_cannot_name_a_folder(home, tmp_path):
    box = opened(home, tmp_path, "atril", home / "Downloads/a.pdf", env={"XAUTHORITY": str(home)})
    assert box.sources(home) == {"Downloads/a.pdf": "ro"}


def test_program_list_and_environment(home, tmp_path):
    assert run(home, tmp_path, "bash")[0].returncode == 64
    code = tmp_path / "env"
    code.write_text("echo PWNED\n")
    p, _ = run(home, tmp_path, "atril", env={"BASH_ENV": str(code), "ENV": str(code)})
    assert "PWNED" not in p.stdout + p.stderr


# ---- real namespaces ---------------------------------------------------------------------------------------------
LOOK = "cd /; find \"$HOME\" /case /tmp -type f; for f in \"$@\"; do echo new >\"$f\" && echo wrote; done"


@pytest.fixture
def real(home, tmp_path):
    try:
        ok = subprocess.run(["/usr/bin/bwrap", "--unshare-user", "--unshare-pid", "--unshare-net", "--ro-bind", "/", "/",
                             "--proc", "/proc", "/usr/bin/true"], capture_output=True, timeout=30).returncode == 0
    except OSError:
        ok = False
    if not ok:
        if os.environ.get("OSINT_REQUIRE_BWRAP"):
            pytest.fail("no user namespaces here")
        pytest.skip("no user namespaces here")
    text = SCRIPT.read_text()
    for prog in ("mousepad", "$prog"):
        assert text.count(f"/usr/bin/{prog}") == 1
    text = text.replace('cmd=("/usr/bin/$prog")', "cmd=(/bin/bash -c \"$LOOK\" x)")
    text = text.replace("cmd=(/usr/bin/mousepad --disable-server)", "cmd=(/bin/bash -c \"$LOOK\" x)")
    script = tmp_path / "open-file"
    script.write_text(text)

    def look(prog, *args):
        p = subprocess.run(["/bin/bash", "-p", str(script), prog, *map(str, args)], capture_output=True, text=True, timeout=60,
                           env={"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LOOK": LOOK})
        return sorted(set(p.stdout.split("\n")[:-1]))       # the home directory of a test is in /tmp
    return look


def test_real_download(home, real):
    f = home / "Downloads/a.pdf"
    assert real("atril", f) == [str(f)]
    assert f.read_text() == "Downloads/a.pdf"
    assert real("mousepad", f) == [str(f), "wrote"]
    assert f.read_text() == "new\n"


def test_real_case(home, real):
    c = case(home / "work/c1")
    all_files = ["/case/c1/case.db", "/case/c1/evidence/e.pdf", "/case/c1/files/t.pdf"]
    assert real("atril", c / "evidence/e.pdf") == all_files
    assert (c / "evidence/e.pdf").read_text() == "e"
    assert real("mousepad", c / "files/t.pdf") == [*all_files, "wrote"]
