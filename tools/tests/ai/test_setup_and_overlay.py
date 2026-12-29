from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from osint_os.ai import launch, setup
from osint_os.ai import providers as P

REPO = Path(__file__).resolve().parents[3]
LOCKS = REPO / "installer/locks/ai-clis"
OVL = REPO / "os/overlay/includes.chroot"
PINS = {"claude": ("@anthropic-ai/claude-code", "2.1.337"), "codex": ("@openai/codex", "0.175.0")}


@pytest.fixture(autouse=True)
def direct_connection(monkeypatch, tmp_path_factory) -> None:
    mode = tmp_path_factory.mktemp("run") / "net-mode"
    mode.write_text("direct\n")
    monkeypatch.setattr(setup, "NET_MODE_FILE", str(mode))


@pytest.mark.parametrize("cli", sorted(PINS))
def test_lockfiles_are_exact_and_integrity_pinned(cli: str) -> None:
    pkg = json.loads((LOCKS / cli / "package.json").read_text())
    name, ver = PINS[cli]
    assert pkg["dependencies"] == {name: ver}                       # exact, no ranges / latest
    lock = json.loads((LOCKS / cli / "package-lock.json").read_text())
    assert lock["lockfileVersion"] >= 3
    entries = {k: v for k, v in lock["packages"].items() if k}
    assert entries
    for path, meta in entries.items():
        assert meta["resolved"].startswith("https://registry.npmjs.org/"), path
        assert re.fullmatch(r"sha512-[A-Za-z0-9+/]+=*", meta["integrity"]), path
        assert ver in meta["version"], path
    # claude-code declares a postinstall (copies the platform binary over a stub): install-cli
    # unpacks the platform package only and the program is started directly, so no package script ever runs.
    scripts = {k for k, m in entries.items() if m.get("hasInstallScript")}
    assert scripts <= {"node_modules/@anthropic-ai/claude-code"}


def test_pinned_version(monkeypatch) -> None:
    monkeypatch.setattr(setup, "LOCKS", LOCKS)
    assert setup.pinned_version("claude") == "2.1.337"
    assert setup.pinned_version("codex") == "0.175.0"
    assert setup.cli_installed("claude") is False


def test_setup_usage_and_no_tty(monkeypatch, capsys) -> None:
    assert setup.main([]) == 2 and setup.main(["gpt"]) == 2 and setup.main(["claude", "x"]) == 2
    monkeypatch.setattr(P, "lookup_key", lambda _p: None)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert setup.main(["grok"]) == 1
    assert "Studio" in capsys.readouterr().err
    assert P.load_config()["providers"]["xai"]["enabled"] is False


def test_setup_ollama(monkeypatch) -> None:
    monkeypatch.setattr(setup, "check_ollama", lambda: True)
    assert setup.main(["ollama"]) == 0
    assert P.load_config()["providers"]["ollama"]["enabled"] is True


def test_setup_grok_stores_key(monkeypatch) -> None:
    stored = {}
    monkeypatch.setattr(P, "lookup_key", lambda _p: None)
    monkeypatch.setattr(P, "store_key", lambda pid, key: stored.update({pid: key}))
    monkeypatch.setattr(setup.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(setup.getpass, "getpass", lambda prompt: "xai-abcdefgh12345")
    assert setup.main(["grok"]) == 0
    assert stored == {"xai": "xai-abcdefgh12345"}
    assert P.load_config()["providers"]["xai"]["enabled"] is True


def test_launch_argv() -> None:
    argv = launch.argv_for("claude")
    assert argv[1:] == ["-u", "osint-ai", "--", "/usr/lib/osint-os/ai/launch", "claude"]
    with pytest.raises(ValueError):
        launch.argv_for("bash")
    assert launch.main(["bash"]) == 2


# ----------------------------------------------------------------------------- overlay files
def test_sudoers_rule_is_exact() -> None:
    text = (OVL / "etc/sudoers.d/osint-ai").read_text()
    rules = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    assert "osint ALL=(osint-ai) NOPASSWD: OSINT_AI_LAUNCH" in rules
    assert "*" not in text and "ALL=(ALL" not in text and "root" not in text.split("#")[-1]
    if shutil.which("visudo"):
        r = subprocess.run(["visudo", "-cf", str(OVL / "etc/sudoers.d/osint-ai")], capture_output=True,
                           check=False)
        assert r.returncode == 0, r.stderr


def test_launcher_rejects_bad_argv() -> None:
    launcher = OVL / "usr/lib/osint-os/ai/launch"
    for argv in ([], ["bash"], ["claude", "--dangerously-skip-permissions"], ["claude;id"]):
        r = subprocess.run(["sh", str(launcher), *argv], capture_output=True, check=False)
        assert r.returncode == 64, argv
    r = subprocess.run(["sh", str(launcher), "claude"], capture_output=True, check=False)
    assert r.returncode in (64, 77)     # not osint-ai


MCP = """#!/bin/sh
{ echo "$@"; env; } >"$(dirname "$0")/asked"
echo noise; echo noise >&2
%s
"""


def _launch(tmp_path: Path, *argv: str, answer: str = "exit 1", stdin: int = subprocess.DEVNULL,
            **env: str) -> tuple[list[str], str]:
    """The real launcher, paths in a temporary directory -> (arguments of the program, what osint-mcp got)."""
    text = (OVL / "usr/lib/osint-os/ai/launch").read_text()
    arch = {"x86_64": ("x64", "x86_64"), "aarch64": ("arm64", "aarch64")}[os.uname().machine]
    clis = tmp_path / "clis"
    vendor = (clis / f"codex/node_modules/@openai/codex-linux-{arch[0]}"
              / f"vendor/{arch[1]}-unknown-linux-musl/bin")
    program = '#!/bin/sh\nprintf "%s\\n" "$@"\nenv >"$HOME/env"\n'
    for path, body in (
            (clis / f"claude/node_modules/@anthropic-ai/claude-code-linux-{arch[0]}/claude", program),
            (vendor / "codex", program), (tmp_path / "bin/id", "#!/bin/sh\necho osint-ai\n"),
            (tmp_path / "bwrap", '#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\nshift\nexec "$@"\n'),
            (tmp_path / "osint-mcp", MCP % answer)):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        path.chmod(0o755)
    (tmp_path / "asked").unlink(missing_ok=True)
    for old, new in (("AI_HOME=/var/lib/osint-ai\n", f"AI_HOME={tmp_path}/home\n"),
                     ("CLIS=/opt/osint-os/ai-clis\n", f"CLIS={clis}\n"),
                     ("/usr/bin/bwrap ", f"{tmp_path}/bwrap "), (" -k 2 15 ", " -k 1 2 "),
                     ("/usr/local/bin/osint-mcp ", f"{tmp_path}/osint-mcp ")):
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    (tmp_path / "launch").write_text(text)
    r = subprocess.run(["sh", str(tmp_path / "launch"), *argv], capture_output=True, text=True, check=True,
                       timeout=30, stdin=stdin,
                       env={"PATH": f"{tmp_path}/bin:/usr/bin:/bin", "SUDO_UID": "1000", "SECRET": "x"} | env)
    assert "noise" not in r.stdout + r.stderr
    asked = tmp_path / "asked"
    return r.stdout.splitlines(), asked.read_text() if asked.exists() else ""


def test_the_launcher_allows_the_web_search_only_after_a_yes(tmp_path) -> None:
    out, asked = _launch(tmp_path, "claude", "kim-1", answer="exit 0")
    # --allowedTools takes all words up to the next option
    assert out[:3] == ["--allowedTools", "WebSearch", "--append-system-prompt"] and len(out) == 4
    assert "open case is: kim-1." in out[3]
    lines = asked.splitlines()
    assert lines[0] == "--web-allowed kim-1" and "SECRET" not in asked
    assert {"OSINT_GATEWAY_SOCK=/run/osint-gw/1000/gateway.sock", "OSINT_MCP_CLIENT=claude"} <= set(lines)
    out, _ = _launch(tmp_path, "codex", "kim-1", answer="exit 0")
    assert out[:2] == ["-c", 'web_search="cached"'] and out[-1].startswith("developer_instructions=")
    assert len(out) == 6


def test_the_launcher_binds_the_session_to_the_case(tmp_path) -> None:
    """The name reaches osint-mcp: Claude Code hands on its environment, Codex what ``env_vars`` names."""
    import tomllib
    for name in ("claude", "codex"):
        out, _ = _launch(tmp_path, name, "kim-1")
        assert "OSINT_MCP_CASE=kim-1" in (tmp_path / "home/env").read_text().splitlines()
        assert "refuse every other case" in out[-1]
        if name == "codex":
            env = tomllib.loads(out[1])["mcp_servers"]["osint"]["env_vars"]
            assert env == ["OSINT_GATEWAY_SOCK", "OSINT_MCP_CASE"]
        _launch(tmp_path, name)
        assert "OSINT_MCP_CASE=" in (tmp_path / "home/env").read_text().splitlines()


@pytest.mark.parametrize("answer", ["exit 1", "exit 2", "kill -9 $$", "exec sleep 20"])
def test_the_launcher_adds_nothing_after_any_other_answer(tmp_path, answer) -> None:
    out, asked = _launch(tmp_path, "claude", "kim-1", answer=answer)
    assert len(out) == 2 and out[0] == "--append-system-prompt" and asked
    out, _ = _launch(tmp_path, "codex", "kim-1", answer=answer)
    assert len(out) == 4 and "web_search" not in " ".join(out)


def test_the_launcher_without_a_case_asks_nobody(tmp_path) -> None:
    for name in ("claude", "codex"):
        assert _launch(tmp_path, name, answer="exit 0") == ([""], "")


@pytest.mark.parametrize(("lang", "says"), [("ko_KR.UTF-8", "브라우저에 코드가 나오면"),
                                            ("en_US.UTF-8", "If the browser shows a code")])
def test_the_launcher_explains_the_sign_in_once(tmp_path, lang, says) -> None:
    import pty
    files = {"claude": (".claude/.credentials.json", ".claude/projects/x"), "codex": (".codex/auth.json",)}
    for name, known in files.items():
        for there in ("", *known):
            shutil.rmtree(tmp_path / "home", ignore_errors=True)
            if there:
                (tmp_path / "home" / there).parent.mkdir(parents=True)
                (tmp_path / "home" / there).write_text("secret")
            ours, theirs = pty.openpty()
            os.write(ours, b"\n")                               # Enter; without it the launcher waits
            try:
                out, _ = _launch(tmp_path, name, stdin=theirs, LANG=lang)
            finally:
                os.close(ours)
                os.close(theirs)
            text = "\n".join(out)
            assert (says in text and "Ctrl+Shift+V" in text) == (not there) and "secret" not in text
    assert says not in "\n".join(_launch(tmp_path, "codex", LANG=lang)[0])       # no terminal: nobody to ask


def test_ai_cli_configs() -> None:
    import tomllib
    t = OVL / "usr/lib/osint-os/ai/templates"
    for f in (t / "osint-ai/codex-config.toml",):
        cfg = tomllib.loads(f.read_text())
        assert cfg["approval_policy"] == "on-request" and cfg["sandbox_mode"] == "workspace-write"
        assert cfg["mcp_servers"]["osint"]["command"] == "/usr/local/bin/osint-mcp"
        assert cfg["sandbox_workspace_write"]["network_access"] is False
        assert cfg["web_search"] == "disabled"          # ai/launch turns it on for a case
    for f in (t / "osint-ai/claude.json",):
        assert json.loads(f.read_text())["mcpServers"]["osint"]["type"] == "stdio"
    for f in (t / "osint-ai/claude-settings.json", t / "managed-settings.json"):
        perms = json.loads(f.read_text())["permissions"]
        assert "Bash(osint approvals*)" in perms["deny"] and "Bash(sudo*)" in perms["deny"]
        assert "Bash" not in perms.get("allow", [])
        assert not any("WebSearch" in perms.get(k, []) for k in ("allow", "ask", "deny"))
    assert json.loads((t / "managed-settings.json").read_text())["permissions"][
        "disableBypassPermissionsMode"] == "disable"
    # M-5: agent CLIs must never be pre-configured for the investigator account
    assert not (OVL / "etc/skel/.claude.json").exists()
    assert not (OVL / "etc/skel/.codex/config.toml").exists()


def test_user_unit_has_no_network_listener() -> None:
    unit = (OVL / "usr/lib/systemd/user/osint-gatewayd.service").read_text()
    assert "ExecStart=/opt/osint-os/venv/bin/python3 -I -m osint_os.ai.gatewayd" in unit
    assert "ListenStream" not in unit and "ConditionUser=osint" in unit


def test_sudo_is_absolute_not_path_lookup(monkeypatch, tmp_path) -> None:
    """Review L-5: a planted `sudo` earlier in $PATH must never be executed."""
    fake = tmp_path / "sudo"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    assert launch.argv_for("claude")[0] == "/usr/bin/sudo"
    assert setup.SUDO == "/usr/bin/sudo"
    from osint_os.core import system_cmds
    from osint_os.studio import system
    assert system_cmds.SUDO == system.SUDO == "/usr/bin/sudo"


def test_setup_reports_a_stopped_gateway(monkeypatch, capsys, tmp_path) -> None:
    monkeypatch.setattr(setup, "install_cli", lambda _c: True)
    monkeypatch.setattr(P, "lookup_key", lambda _p: None)
    monkeypatch.setattr(setup, "ask_key", lambda *_a, **_k: False)
    monkeypatch.setenv("OSINT_GATEWAY_SOCK", str(tmp_path / "none.sock"))
    assert setup.main(["claude"]) == 1
    e = capsys.readouterr().err
    assert "PROBLEM: the AI gateway is not running" in e and "systemctl --user restart osint-gatewayd" in e
    monkeypatch.setattr(setup, "gateway_problem", lambda _p: None)
    assert setup.main(["claude"]) == 0
    monkeypatch.setattr("os.execv", lambda *_a: pytest.fail("must not start the CLI"))
    assert launch.main(["claude"]) == 1


def test_first_start_installs_the_cli(monkeypatch, tmp_path) -> None:
    done: list[str] = []
    started: list[list[str]] = []
    monkeypatch.setattr(launch, "gateway_problem", lambda _p: None)
    monkeypatch.setattr(setup, "CLI_ROOT", tmp_path)
    monkeypatch.setattr("os.execv", lambda _p, argv: started.append(argv))
    monkeypatch.setattr(setup, "install_cli", lambda c: bool(done.append(c)))
    assert launch.main(["claude"]) == 1 and done == ["claude"] and not started   # failed: nothing starts
    monkeypatch.setattr(setup, "install_cli", lambda c: not done.append(c))
    launch.main(["claude"])
    assert done == ["claude"] * 2 and len(started) == 1
    (tmp_path / "claude").mkdir()
    launch.main(["claude"])
    assert done == ["claude"] * 2 and len(started) == 2      # there already: no download


# -- install-cli without npm: a stand-in for curl, everything else is real
def _install(tmp_path: Path, *, good: bool = True, address: str = "", mode: str = "direct",
             proxy: str = "") -> tuple[subprocess.CompletedProcess, Path]:
    arch = {"x86_64": "x64", "aarch64": "arm64"}[os.uname().machine]
    pkg = f"node_modules/@anthropic-ai/claude-code-linux-{arch}"
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        info = tarfile.TarInfo("package/claude")
        info.size = 4
        tar.addfile(info, io.BytesIO(b"prog"))
    raw = data.getvalue()
    locks, root, stubs = tmp_path / "locks/claude", tmp_path / "root", tmp_path / "stubs"
    for d in (locks, stubs):
        d.mkdir(parents=True)
    digest = base64.b64encode(hashlib.sha512(raw if good else b"other").digest()).decode()
    (locks / "package.json").write_text("{}")
    (locks / "package-lock.json").write_text(json.dumps({"packages": {pkg: {
        "resolved": address or "https://registry.npmjs.org/@anthropic-ai/x/-/x-1.0.0.tgz",
        "integrity": f"sha512-{digest}"}}}))
    (tmp_path / "file.tgz").write_bytes(raw)
    copy = f'echo "$ALL_PROXY" > {tmp_path}/proxy\ncp "{tmp_path}/file.tgz" "$2"\n'
    (stubs / "curl").write_text('#!/bin/bash\nwhile [ "$1" != -o ]; do shift; done\n' + copy)
    (stubs / "id").write_text("#!/bin/sh\necho 0\n")
    (stubs / "chown").write_text("#!/bin/sh\n")
    (stubs / "install").write_text('#!/bin/sh\nfor d; do :; done\nmkdir -p "$d"\n')
    for f in stubs.iterdir():
        f.chmod(0o755)
    (tmp_path / "net-lib.sh").write_text(f"osint_net_mode() {{ echo {mode}; }}\n"
                                         f"osint_net_setup() {{ ALL_PROXY={proxy}; }}\n")
    text = (OVL / "usr/lib/osint-os/ai/install-cli").read_text()
    for old, new in (("/usr/share/osint-os/ai-clis", str(tmp_path / "locks")),
                     ("/opt/osint-os/ai-clis", str(root)),
                     (". /usr/lib/osint-os/net-lib.sh", f". {tmp_path}/net-lib.sh"),
                     ("PATH=/usr/bin:/bin", f"PATH={stubs}:/usr/bin:/bin")):
        assert old in text
        text = text.replace(old, new)
    script = tmp_path / "install-cli"
    script.write_text(text)
    r = subprocess.run(["sh", str(script), "claude"], capture_output=True, text=True, check=False,
                       env={"PATH": f"{stubs}:/usr/bin:/bin"})
    return r, root


def test_install_cli_needs_no_npm(tmp_path) -> None:
    r, root = _install(tmp_path)
    assert r.returncode == 0, r.stderr
    [prog] = root.glob("claude/node_modules/@anthropic-ai/claude-code-linux-*/claude")
    assert prog.read_bytes() == b"prog" and os.access(prog, os.X_OK)
    assert (root / "claude/package-lock.json").is_file()            # what cli_installed() compares
    assert not list(root.glob("**/*.tgz")) and not list(root.glob(".install-*"))
    assert "npm ci" not in (OVL / "usr/lib/osint-os/ai/install-cli").read_text()


@pytest.mark.parametrize(("bad", "says"), [({"good": False}, "not the pinned one"),
                                           ({"address": "https://example.org/x.tgz"}, "bad lockfile"),
                                           ({"mode": "tor-strict"}, "Tor only"),
                                           ({"address": "http://registry.npmjs.org/x.tgz"}, "bad lockfile")])
def test_install_cli_refuses(tmp_path, bad, says) -> None:
    r, root = _install(tmp_path, **bad)
    assert r.returncode != 0 and says in r.stderr
    assert not (root / "claude").exists() and not list(root.glob(".install-*"))


def test_install_cli_downloads_through_tor(tmp_path) -> None:
    r, _ = _install(tmp_path, mode="tor", proxy="socks5h://osint-update@127.0.0.1:9050")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "proxy").read_text() == "socks5h://osint-update@127.0.0.1:9050\n"


def test_tor_only_is_said_first(monkeypatch, capsys, tmp_path) -> None:
    mode = tmp_path / "net-mode"
    mode.write_text("tor-strict\n")
    monkeypatch.setattr(setup, "NET_MODE_FILE", str(mode))
    for name in ("install_cli", "ask_key"):
        monkeypatch.setattr(setup, name, lambda *_a, **_k: pytest.fail("too late"))
    monkeypatch.setattr("os.execv", lambda *_a: pytest.fail("must not start"))
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)
    for lang, says in (("ko_KR.UTF-8", "Tor 전용"), ("en_US.UTF-8", "Tor only")):
        monkeypatch.setenv("LANG", lang)
        assert launch.main(["claude"]) == 1 and setup.main(["claude"]) == 1
        e = capsys.readouterr().err
        assert e.count(says) == 2 and e.count("osint net tor off") == 2


def test_no_key_question_after_a_failed_installation(monkeypatch) -> None:
    monkeypatch.setattr(setup, "install_cli", lambda _c: False)
    monkeypatch.setattr(setup, "ask_key", lambda *_a, **_k: pytest.fail("asked"))
    assert setup.main(["claude"]) == 1


@pytest.fixture
def installer(monkeypatch, tmp_path):
    """install_cli up to the call of the root helper, whose exit status is given."""
    helper = tmp_path / "helper"
    helper.touch()
    monkeypatch.setattr(setup, "LOCKS", LOCKS)
    monkeypatch.setattr(setup, "SUDO", str(helper))
    monkeypatch.setattr(setup, "INSTALL_HELPER", str(helper))
    monkeypatch.setattr(setup, "PENDING", tmp_path / "pending")
    monkeypatch.setattr(setup.sys.stdin, "isatty", lambda: True, raising=False)
    for name in ("LC_ALL", "LC_MESSAGES"):
        monkeypatch.delenv(name, raising=False)

    def run(rc: int | None, lang: str) -> bool:
        def call(argv, **_k):
            assert rc is not None, "sudo must not be asked"
            return subprocess.CompletedProcess(argv, rc)
        monkeypatch.setenv("LANG", lang)
        monkeypatch.setattr(setup.subprocess, "run", call)
        return setup.install_cli("claude")
    return run


@pytest.mark.parametrize(("lang", "disk", "reasons"), [
    ("ko_KR.UTF-8", "디스크 암호가 아닙니다", {75: "인터넷 연결", 65: "정해 둔 것과 달라서",
                                       1: "비밀번호가 틀렸거나", 69: "69"}),
    ("en_US.UTF-8", "not the one of the disk", {75: "Check the connection", 65: "not the expected one",
                                                1: "password was wrong", 69: "69"})])
def test_a_failed_installation_says_why(installer, capsys, lang, disk, reasons) -> None:
    for rc, why in reasons.items():
        assert installer(rc, lang) is False
        e = capsys.readouterr().err
        assert disk in e and why in e


@pytest.mark.parametrize(("lang", "menu", "entry"), [("ko_KR.UTF-8", "비밀번호 설정", "Name[ko]="),
                                                     ("en_US.UTF-8", "Set OSINT OS password", "Name=")])
def test_no_installation_before_a_password_is_chosen(installer, capsys, lang, menu, entry) -> None:
    setup.PENDING.touch()
    assert installer(None, lang) is False
    assert f"OSINT OS > {menu}" in capsys.readouterr().err
    desktop = (OVL / "usr/share/applications/osint-set-password.desktop").read_text()
    assert f"\n{entry}{menu}\n" in desktop                  # the name the menu shows


def test_setup_says_that_no_key_is_needed(monkeypatch, capsys) -> None:
    monkeypatch.setattr(setup, "install_cli", lambda _c: True)
    monkeypatch.setattr(setup, "gateway_problem", lambda _p: None)
    monkeypatch.setattr(P, "lookup_key", lambda _p: None)
    monkeypatch.setattr(setup, "ask_key", lambda *_a, **_k: False)
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)
    for lang, says in (("ko_KR.UTF-8", "Claude Code에는 API 키가 필요 없습니다"),
                       ("C.UTF-8", "does not need an API key")):
        monkeypatch.setenv("LANG", lang)
        assert setup.main(["claude"]) == 0 and says in capsys.readouterr().err
