from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from osint_os.ai import launch, setup
from osint_os.ai import providers as P

REPO = Path(__file__).resolve().parents[3]
LOCKS = REPO / "installer/locks/ai-clis"
OVL = REPO / "os/overlay/includes.chroot"
PINS = {"claude": ("@anthropic-ai/claude-code", "2.1.337"), "codex": ("@openai/codex", "0.175.0")}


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
    # claude-code declares a postinstall (copies the platform binary over a stub): we install with
    # --ignore-scripts and exec the platform binary directly, so no package script ever runs.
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
