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


def test_ai_cli_configs() -> None:
    import tomllib
    t = OVL / "usr/lib/osint-os/ai/templates"
    for f in (t / "osint-ai/codex-config.toml",):
        cfg = tomllib.loads(f.read_text())
        assert cfg["approval_policy"] == "on-request" and cfg["sandbox_mode"] == "workspace-write"
        assert cfg["mcp_servers"]["osint"]["command"] == "/usr/local/bin/osint-mcp"
        assert cfg["sandbox_workspace_write"]["network_access"] is False
    for f in (t / "osint-ai/claude.json",):
        assert json.loads(f.read_text())["mcpServers"]["osint"]["type"] == "stdio"
    for f in (t / "osint-ai/claude-settings.json", t / "managed-settings.json"):
        perms = json.loads(f.read_text())["permissions"]
        assert "Bash(osint approvals*)" in perms["deny"] and "Bash(sudo*)" in perms["deny"]
        assert "Bash" not in perms.get("allow", [])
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
