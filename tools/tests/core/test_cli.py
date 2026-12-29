from __future__ import annotations

import json
from pathlib import Path

import pytest

from osint_os import __version__, cli
from osint_os.core import system_cmds
from osint_os.core.entities import Entity

from . import dummies


@pytest.fixture(autouse=True)
def dummy_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("osint_os.core.runtime.default_registry",
                        lambda: {"test.good": dummies.GoodModule, "test.active": dummies.ActiveModule})
    monkeypatch.setattr("osint_os.api.default_registry",
                        lambda: {"test.good": dummies.GoodModule, "test.active": dummies.ActiveModule})
    monkeypatch.setattr("osint_os.config._env_proxy", lambda: "")


def run(capsys, *argv: str) -> tuple[int, str, str]:
    rc = cli.main(list(argv))
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


def test_version(capsys) -> None:
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0 and __version__ in capsys.readouterr().out


def test_usage_errors_exit_1(capsys) -> None:
    with pytest.raises(SystemExit) as e:
        cli.main(["bogus"])
    assert e.value.code == 1
    with pytest.raises(SystemExit) as e:
        cli.main(["case", "new"])
    assert e.value.code == 1


def test_detect(capsys) -> None:
    rc, out, _ = run(capsys, "detect", "--json", "example.com")
    assert rc == 0 and json.loads(out.splitlines()[0]) == {"type": "domain", "value": "example.com"}


def test_case_lifecycle_and_run(capsys, isolated_env: Path) -> None:
    assert run(capsys, "case", "new", "demo", "--scope", "example.com")[0] == 0
    assert run(capsys, "case", "new", "Bad Name")[0] == 1
    rc, out, _ = run(capsys, "case", "list", "--json")
    assert rc == 0 and json.loads(out)["name"] == "demo"
    assert run(capsys, "case", "use", "nope")[0] == 2
    rc, out, _ = run(capsys, "run", "example.com", "--json")
    events = [json.loads(line) for line in out.splitlines()]
    assert rc == 0 and events[0]["kind"] == "started" and events[-1]["kind"] == "finished"
    rc, out, _ = run(capsys, "run", "example.com", "-m", "nope")
    assert rc == 2
    rc, out, _ = run(capsys, "pivot", "domain:example.com", "-m", "test.good")
    assert rc == 0 and "done: ok" in out
    assert run(capsys, "pivot", "domain:missing.example")[0] == 2
    rc, out, _ = run(capsys, "case", "verify")
    assert rc == 0 and "audit: OK" in out
    rc, out, _ = run(capsys, "graph", "--format", "dot")
    assert rc == 0 and out.startswith("digraph") and '"ip:93.184.215.14"' in out
    rc, out, _ = run(capsys, "report", "--format", "html")
    assert rc == 0 and Path(out.strip()).is_file()
    rc, out, _ = run(capsys, "case", "export", "-o", str(isolated_env / "out.tar.zst"))
    assert rc == 0 and Path(out.strip()).is_file()
    assert (isolated_env / "home/.config/osint-os/current-case").read_text().strip() == "demo"


def test_no_case_selected(capsys) -> None:
    assert run(capsys, "run", "example.com")[0] == 2


def test_active_needs_tty(capsys) -> None:
    run(capsys, "case", "new", "act", "--scope", "example.com")
    rc, _, err = run(capsys, "run", "example.com", "--active")
    assert rc == 3 and "interactive" in err


def test_active_needs_scope(capsys) -> None:
    run(capsys, "case", "new", "noscope")
    rc, _, err = run(capsys, "run", "example.com", "--active")
    assert rc == 3 and "scope" in err


def test_active_with_tty_confirmation(capsys, monkeypatch) -> None:
    run(capsys, "case", "new", "act2", "--scope", "example.com")
    monkeypatch.setattr("osint_os.core.confirm.has_tty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "act2")
    rc, out, _ = run(capsys, "run", "example.com", "--active", "-m", "test.active")
    assert rc == 0 and "done: ok" in out


def _approval(name: str = "apc") -> str:
    from osint_os import api
    run_capsys = api.create_case(name, scope=["example.com"])
    ap = run_capsys.create_approval(actor="mcp:claude", tool="run_active", args={"t": "example.com"})
    run_capsys.close()
    return ap["id"]


def test_approvals_refused_without_human(capsys) -> None:
    aid = _approval()
    rc, _, err = run(capsys, "approvals", "approve", aid)
    assert rc == 3 and "human" in err
    from osint_os import api
    with api.open_case("apc") as c:
        assert c.get_approval(aid)["status"] == "pending"
        assert c.audit()[-1]["result"].startswith("denied")


def test_approvals_tty_challenge(capsys, monkeypatch) -> None:
    aid = _approval()
    monkeypatch.setattr("osint_os.core.confirm.has_tty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "wrong!")
    assert run(capsys, "approvals", "approve", aid)[0] == 3
    monkeypatch.setattr("builtins.input", lambda prompt="": aid[-6:])
    rc, out, _ = run(capsys, "approvals", "deny", aid)
    assert rc == 0 and "denied" in out
    assert run(capsys, "approvals", "approve", aid)[0] == 3     # already resolved


def test_approvals_dialog(capsys, monkeypatch) -> None:
    aid = _approval()
    monkeypatch.setenv("DISPLAY", ":0")
    calls = []
    monkeypatch.setattr("osint_os.core.confirm.shutil.which", lambda n: "/usr/bin/zenity")

    class P:
        returncode = 0

    def fake_run(argv, **kw):
        calls.append(argv)
        return P()
    monkeypatch.setattr("osint_os.core.confirm.subprocess.run", fake_run)
    rc, out, _ = run(capsys, "approvals", "approve", aid)
    assert rc == 0 and "approved" in out
    assert calls[0][:3] == ["/usr/bin/zenity", "--question", "--no-markup"]
    assert any(aid in a for a in calls[0])
    rc, out, _ = run(capsys, "approvals", "list", "--case", "apc", "--json")
    assert json.loads(out)["status"] == "approved"


def test_net_and_update_delegate(capsys, monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(system_cmds, "LIBEXEC", tmp_path / "missing")
    assert run(capsys, "net", "status")[0] == 2
    assert run(capsys, "net", "tor", "maybe")[0] == 1
    lib = tmp_path / "lib"
    lib.mkdir()
    for n in ("osint-net", "osint-update", "install-tool"):
        (lib / n).write_text("")
    monkeypatch.setattr(system_cmds, "LIBEXEC", lib)
    seen = []
    monkeypatch.setattr(system_cmds, "_run", lambda argv: seen.append(argv) or 0)
    monkeypatch.setattr(system_cmds, "_interactive", lambda: False)
    assert run(capsys, "net", "tor", "on")[0] == 0
    assert run(capsys, "update", "--check")[0] == 0
    assert seen[0][1:] == ["-n", "--", str(lib / "osint-net"), "tor", "on"]
    assert seen[1][1:] == ["-n", "--", str(lib / "osint-update"), "--check"]
    # I-1: on a terminal sudo may ask for the password (no NOPASSWD rule for these helpers)
    monkeypatch.setattr(system_cmds, "_interactive", lambda: True)
    assert run(capsys, "update")[0] == 0
    assert seen[2][1:] == ["--", str(lib / "osint-update")]


def test_tools(capsys, monkeypatch, tmp_path: Path) -> None:
    lock = tmp_path / "tools.lock.json"
    lock.write_text(json.dumps({"schema": 1, "tools": [{"name": "maigret", "version": "0.5.0",
                                                         "kind": "python"}]}))
    monkeypatch.setattr(system_cmds, "TOOLS_LOCK", lock)
    monkeypatch.setattr(system_cmds, "LIBEXEC", tmp_path)
    (tmp_path / "install-tool").write_text("")
    seen = []
    monkeypatch.setattr(system_cmds, "_run", lambda argv: seen.append(argv) or 0)
    rc, out, _ = run(capsys, "tools", "list", "--json")
    assert rc == 0 and json.loads(out)["name"] == "maigret"
    assert run(capsys, "tools", "install", "evil;rm")[0] == 2
    assert run(capsys, "tools", "install", "maigret")[0] == 0 and seen[-1][-1] == "maigret"


def test_doctor_builtin(capsys, monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(system_cmds, "LIBEXEC", tmp_path)
    rc, out, _ = run(capsys, "doctor", "--json")
    checks = {json.loads(line)["check"] for line in out.splitlines()}
    assert {"python", "sandbox", "cases_dir", "catalog"} <= checks and rc in (0, 4)


def test_doctor_says_that_an_update_was_interrupted(capsys, monkeypatch, tmp_path: Path) -> None:
    backup, lib = tmp_path / "update-backup", tmp_path / "lib"
    (lib / "selftest").mkdir(parents=True)
    monkeypatch.setattr(system_cmds, "LIBEXEC", lib)
    monkeypatch.setattr(system_cmds, "UPDATE_BACKUP", backup)
    monkeypatch.setattr(system_cmds, "UPDATE_LOCK", tmp_path / "lock")

    def update() -> dict:
        out = run(capsys, "doctor", "--json")[1]
        return next(c for c in map(json.loads, out.splitlines()) if c["check"] == "update")

    assert update()["ok"]
    backup.mkdir()
    assert update()["ok"]               # killed while it saved: nothing was changed yet
    (backup / "complete").touch()
    assert not update()["ok"] and "same update command again" in update()["detail"]
    with (tmp_path / "lock").open("w") as lock:
        import fcntl
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert update()["ok"]           # it runs at this moment
    lstat = system_cmds.os.lstat

    def of_root(p, **kw):               # what everybody but root gets
        if str(p).endswith("complete"):
            raise PermissionError(p)
        return lstat(p, **kw)

    monkeypatch.setattr(system_cmds.os, "lstat", of_root)
    assert "did not end" in update()["detail"]
    selftest = lib / "selftest" / "run-all"
    selftest.write_text("""#!/bin/sh
[ -z "$1" ] || echo '{"status":"PASS","pass":1,"fail":0,"total":1,"results":[{"status":"PASS","id":"a"}]}'
""")
    selftest.chmod(0o755)
    rc, out, _ = run(capsys, "doctor", "--json")
    d = json.loads(out)
    assert (rc, d["status"], d["fail"], d["total"], d["results"][-1]["id"]) == (1, "FAIL", 1, 2,
                                                                               "update.interrupted")
    rc, out, _ = run(capsys, "doctor")
    assert rc == 1 and out.startswith("FAIL update.interrupted ")


def test_terminal_escapes_stripped(capsys) -> None:
    rc, out, _ = run(capsys, "detect", "evil\x1b]0;pwned\x07name")
    assert "\x1b" not in out and "\x07" not in out




def test_fast_commands_do_not_import_network_stack() -> None:
    """P-7: `osint --version|security|net|doctor` must not import httpx / dnspython / anyio."""
    import subprocess
    import sys
    code = ("import sys\nfrom osint_os import cli\n"
            "for argv in (['--version'], ['net', 'tor', 'bogus'], ['security', '--brief']):\n"
            "    try:\n        cli.main(argv)\n    except SystemExit:\n        pass\n"
            "mods = ('httpx', 'httpcore', 'anyio', 'asyncio', 'dns', "
            "'osint_os.core.runtime', 'osint_os.api')\n"
            "print('HEAVY=' + ','.join(m for m in mods if m in sys.modules))\n")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=False)
    assert r.returncode == 0, r.stderr
    assert "osint-os " in r.stdout and r.stdout.strip().splitlines()[-1] == "HEAVY="


def test_case_name_says_what_is_allowed(capsys) -> None:
    rc, _, err = run(capsys, "case", "new", "한성 도메인")
    assert rc == 1 and "small letters a-z, digits, dot, - and _" in err and "--title" in err


def test_csv_is_named_as_the_zip_it_is(capsys, tmp_path: Path) -> None:
    run(capsys, "case", "new", "z")
    export = ("case", "export", "--format", "csv", "-o")
    rc, out, err = run(capsys, *export, str(tmp_path / "out.csv"))
    assert rc == 0 and out.strip() == str(tmp_path / "out.csv.zip") and "ZIP" in err
    assert (tmp_path / "out.csv.zip").is_file() and not (tmp_path / "out.csv").exists()
    rc, out, err = run(capsys, *export, str(tmp_path / "b.zip"))
    assert rc == 0 and out.strip() == str(tmp_path / "b.zip") and err == ""
    assert run(capsys, *export, str(tmp_path))[1].strip().endswith(".csv.zip")


@pytest.mark.parametrize("command, words", [
    ("watch", ["add ID", "changes [N]", "auto on|off|status",
               "osint watch add domain:example.com --every daily"]),
    ("case", ["verify", "import FILE", "osint case new", "file to write, or an existing folder"])])
def test_help_says_what_the_actions_do(capsys, command: str, words: list[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main([command, "--help"])
    text = capsys.readouterr().out
    assert all(w in text for w in words)


def test_report_options(capsys, isolated_env, monkeypatch) -> None:
    import io
    assert run(capsys, "case", "new", "rep")[0] == 0
    with cli._open(None) as c:
        c.store.upsert_entity(Entity("person", "Jane Roe"))
        c.save_report_draft({"title": "Saved title", "author": "Saved Author"})
    out_file = isolated_env / "r.html"
    text = isolated_env / "s.txt"
    text.write_text("\ufeffJane Roe was seen.\n두 번째 줄", encoding="utf-8")
    rc, out, err = run(capsys, "report", "-o", str(out_file), "--author", "Me", "--summary-file", str(text),
                       "--section", "summary,method", "--appendix", "log", "--mask", "names", "--mask",
                       "phones")
    page = out_file.read_text()
    assert rc == 0 and out.strip() == str(out_file) and "hidden in this file: names, phones" in err
    assert "Saved title" in page and "Me</dd>" in page and "[name 1] was seen.\n두 번째 줄" in page
    assert "Jane" not in page and "Appendix B" in page
    assert "Appendix A" not in page and "Key findings" not in page
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"from a pipe")))
    assert run(capsys, "report", "-o", str(out_file), "--summary-file", "-", "--mask", "none")[0] == 0
    assert "from a pipe" in out_file.read_text()
    with cli._open(None) as c:              # what is given on the command line is for this one file
        assert c.report_draft()["author"] == "Saved Author" and c.report_draft()["summary"] == ""
    for bad in (["--section", "nope"], ["--mask", "faces"], ["--appendix", "x"], ["--title", "x" * 121]):
        assert run(capsys, "report", *bad)[0] == 1
    assert run(capsys, "report", "--summary-file", str(isolated_env / "none.txt"))[0] == 2


def test_nothing_is_left_out_in_silence(capsys) -> None:
    run(capsys, "case", "new", "many")
    with cli._open(None) as c:
        for i in range(12):
            c.store.upsert_entity(Entity("domain" if i % 2 else "keyword", f"n{i:02}.example.com"))
        assert (c.count_entities(), c.count_entities("n0"), c.count_entities("n0", "domain")) == (12, 10, 5)
        assert c.store.count_entities(q="%") == 0
        whole = c.entities()
        assert [e for n in (0, 5, 10) for e in c.entities(limit=5, offset=n)] == whole
        assert c.entities(q="n0", limit=3, offset=9) == c.entities(q="n0")[9:]
    rc, out, err = run(capsys, "entities", "--limit", "5", "--json")
    assert rc == 0 and len(out.splitlines()) == 5 and "5 of 12 items shown" in err
    assert "2 of 5 items" in run(capsys, "entities", "--limit", "2", "--type", "domain", "--q", "n0")[2]
    assert run(capsys, "entities", "--limit", "12")[2] == ""


@pytest.mark.parametrize("name", ["contract_kim.pdf", "Kim contract.pdf", "계약서.hwp", "notes.md",
                                  "a/b.jpg"])
def test_the_name_of_a_missing_file_is_not_sent_anywhere(capsys, name: str) -> None:
    run(capsys, "case", "new", "files")
    rc, out, err = run(capsys, "run", name)
    assert rc == 2 and not out and "file not found" in err and "--type keyword" in err
    with cli._open(None) as c:
        assert c.store.runs() == [] and c.entities() == []
    assert f"on keyword:{name} " in run(capsys, "run", name, "--type", "keyword")[1]


@pytest.mark.parametrize("text", ["example.com/report.pdf", "https://example.com/a.pdf", "kim@example.md",
                                  "example.com", "1.2.3.4", "kim"])
def test_other_inputs_are_no_missing_file(text: str) -> None:
    from osint_os.core.case import missing_file
    assert not missing_file(text)


def test_words_of_net_and_catalog(capsys, monkeypatch) -> None:
    seen = []
    monkeypatch.setattr(system_cmds, "cmd_net", lambda args: seen.append(args) or 0)
    assert run(capsys, "net", "tor", "strict")[0] == 0 and seen == [["tor", "strict"]]
    assert "on|off|strict" in run(capsys, "net", "tor", "maybe")[2]
    with pytest.raises(SystemExit):
        cli.main(["net", "--help"])
    help_ = capsys.readouterr().out
    assert "tor: on|off|strict" in help_ and "lan: allow|deny" in help_
    rc, out, err = run(capsys, "catalog", "search", "번호판없는말")
    assert rc == 2 and not out and "matches" in err


def test_sudo_says_whose_cases(monkeypatch, capsys) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_USER", "osint")
    cli._note_root("case")
    assert "without sudo" in capsys.readouterr().err
    cli._note_root("doctor")                      # the self-test is meant to run as root
    monkeypatch.delenv("SUDO_USER")
    cli._note_root("case")
    assert capsys.readouterr().err == ""


def test_case_commands_exist() -> None:
    known = cli.build_parser()._subparsers._group_actions[0].choices      # type: ignore[union-attr]
    assert set(known) >= cli._CASE_COMMANDS
