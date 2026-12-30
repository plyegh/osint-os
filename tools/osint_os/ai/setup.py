"""``osint ai setup claude|codex|grok|ollama`` (called by ``osint_os.cli`` as ``main([provider])``).

* claude / codex: install the **pinned** CLI (address and sha512 from the lockfiles in
  ``/usr/share/osint-os/ai-clis/<name>/``; npm is not needed) into
  ``/opt/osint-os/ai-clis/<name>/`` via the root helper ``/usr/lib/osint-os/ai/install-cli``
  (asks for the investigator's sudo password; skipped when the image already ships it), then
  optionally store an API key for Studio's built-in agent. The CLI itself runs as ``osint-ai``
  (``osint ai claude``) and signs in there (``/login`` / ``codex login``); its credentials stay
  in ``/var/lib/osint-ai`` (0700), never in the investigator's home.
* grok: xAI key for Studio (OpenAI-compatible API, tools run locally; no CLI, no remote MCP).
* ollama: local model endpoint (loopback only); no key.

Keys are read with ``getpass`` and stored in libsecret through stdin; never echoed or logged.
"""
from __future__ import annotations

import asyncio
import getpass
import hashlib
import json
import os
import subprocess  # nosec B404 - argv lists only, no shell
import sys
from pathlib import Path

import httpx

from ..config import read_net_mode
from . import providers as P
from .client import gateway_problem
from .client import say as _t
from .gatewayd import default_socket_path

SUDO = "/usr/bin/sudo"   # absolute: never resolve sudo through $PATH

LOCKS = Path(os.environ.get("OSINT_AI_CLI_LOCKS", "/usr/share/osint-os/ai-clis"))
CLI_ROOT = Path("/opt/osint-os/ai-clis")
INSTALL_HELPER = "/usr/lib/osint-os/ai/install-cli"
NET_MODE_FILE = "/run/osint-os/net-mode"
PENDING = Path("/run/osint-os/initial-password-pending")   # no password chosen yet: sudo refuses all
TARGETS = {
    "claude": {"provider": "anthropic", "cli": "claude", "package": "@anthropic-ai/claude-code",
               "login": "inside Claude Code type /login (or use an Anthropic Console API key)"},
    "codex": {"provider": "openai", "cli": "codex", "package": "@openai/codex",
              "login": "inside Codex choose 'Sign in with ChatGPT' or run `codex login`"},
    "grok": {"provider": "xai", "cli": None},
    "ollama": {"provider": "ollama", "cli": None},
}
CLI_NAMES = {"claude": "Claude Code", "codex": "Codex"}
EXIT_OK, EXIT_USAGE, EXIT_FAIL = 0, 2, 1


def _say(msg: str) -> None:
    print(msg, file=sys.stderr)


def tor_only(cli: str) -> bool:
    """In the mode "Tor only" the firewall blocks the AI programs: say so before anything is asked."""
    if read_net_mode(NET_MODE_FILE) != "tor-strict":
        return False
    _say(_t(f"{cli} cannot be used in the mode \"Tor only\": this mode blocks every connection that does "
            "not go through Tor, and so the AI.\n"
            f"To use it, change to a direct connection:  osint net tor off\n"
            f"Then start again:  osint ai {cli}\n"
            "After that, the sites you ask see your real IP address.",
            f"'Tor 전용'에서는 {cli}를 쓸 수 없습니다. "
            "Tor를 거치지 않는 연결을 모두 막는 방식이라 AI도 막힙니다.\n"
            f"쓰려면 직접 연결로 바꾸세요:  osint net tor off\n"
            f"그다음 다시 실행하세요:  osint ai {cli}\n"
            "직접 연결로 바꾸면 조사할 때 접속하는 사이트에 실제 IP 주소가 보입니다."))
    return True


def pinned_version(cli: str) -> str | None:
    try:
        pkg = json.loads((LOCKS / cli / "package.json").read_text())
    except (OSError, ValueError):
        return None
    deps = pkg.get("dependencies") or {}
    return next(iter(deps.values()), None) if len(deps) == 1 else None


def _sha(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def cli_installed(cli: str) -> bool:
    """Installed tree matches the shipped lockfile exactly."""
    want = _sha(LOCKS / cli / "package-lock.json")
    return want is not None and want == _sha(CLI_ROOT / cli / "package-lock.json")


def install_cli(cli: str) -> bool:
    if cli_installed(cli):
        _say(_t(f"{cli} {pinned_version(cli)} is already installed.",
                f"{cli} {pinned_version(cli)}가 이미 설치되어 있습니다."))
        return True
    if not (LOCKS / cli / "package-lock.json").is_file():
        _say(_t(f"{cli} cannot be installed: this copy of OSINT OS is incomplete ({LOCKS / cli} is missing).",
                f"{cli}를 설치할 수 없습니다. OSINT OS에 필요한 파일이 없습니다({LOCKS / cli})."))
        return False
    if PENDING.exists():
        _say(_t(f"Choose your own password first; without it {cli} cannot be installed.\n"
                "Menu OSINT OS > Set OSINT OS password. Then start again.",
                f"먼저 비밀번호를 정하세요. 정하기 전에는 {cli}를 설치할 수 없습니다.\n"
                "메뉴 OSINT OS > 비밀번호 설정에서 정한 뒤 다시 시작하세요."))
        return False
    sudo = SUDO
    if not Path(sudo).is_file() or not Path(INSTALL_HELPER).is_file():
        _say(_t(f"{cli} cannot be installed: this copy of OSINT OS is incomplete "
                f"(sudo or {INSTALL_HELPER} is missing).",
                f"{cli}를 설치할 수 없습니다. OSINT OS에 필요한 파일이 없습니다(sudo나 {INSTALL_HELPER})."))
        return False
    if not sys.stdin.isatty():
        _say(_t(f"The installation needs your password. Run this in a terminal: osint ai setup {cli}",
                f"설치하려면 비밀번호가 필요합니다. 터미널에서 실행하세요: osint ai setup {cli}"))
        return False
    package = f"{TARGETS[cli]['package']}@{pinned_version(cli)}"
    _say(_t(f"Installing {package} (about 100 MB, checked against its pinned hash). "
            "Type your login password, not the one of the disk. It is not shown while you type.",
            f"{package}를 설치합니다. 약 100MB를 내려받고 해시를 확인합니다.\n"
            "로그인 비밀번호를 입력하세요. 디스크 암호가 아닙니다. 입력하는 글자는 화면에 보이지 않습니다."))
    rc = subprocess.run([sudo, INSTALL_HELPER, cli], check=False).returncode  # nosec B603
    if rc != 0 or not cli_installed(cli):
        _say(_t(f"{cli} was not installed. ", f"{cli}를 설치하지 못했습니다. ") + _why(rc))
        return False
    _say(_t(f"{cli} is installed.", f"{cli}를 설치했습니다."))
    return True


def _why(rc: int) -> str:
    """The exit status of install-cli (1: also that of sudo) as a sentence."""
    if rc == 75:
        return _t("The download failed. Check the connection and start again.",
                  "내려받지 못했습니다. 인터넷 연결을 확인하고 다시 시작하세요.")
    if rc == 65:
        return _t("The file that came is not the expected one, so it was thrown away. Start again; if that "
                  "does not help, try another network.",
                  "받은 파일이 정해 둔 것과 달라서 버렸습니다. "
                  "다시 시작해 보고, 그래도 안 되면 다른 네트워크에서 해 보세요.")
    if rc == 1:
        return _t("The password was wrong, or the installation was stopped. See the lines above.",
                  "비밀번호가 틀렸거나 설치가 중단됐습니다. 위에 나온 내용을 확인하세요.")
    return _t(f"The reason is in the lines above (exit {rc}).",
              f"이유는 바로 위에 나와 있습니다(종료 코드 {rc}).")


def ask_key(provider_id: str, *, optional: bool) -> bool:
    name = P.PROVIDERS[provider_id]["name"]
    if not sys.stdin.isatty():
        _say("No terminal: add the key in OSINT Studio -> Settings -> AI instead.")
        return False
    hint = _t(" (Enter to skip)", "(건너뛰려면 Enter)") if optional else ""
    try:
        key = getpass.getpass(f"{name} API key{hint}: ")
    except (EOFError, KeyboardInterrupt):
        _say("")
        return False
    if not key.strip():
        return False
    try:
        P.store_key(provider_id, key)
    except (ValueError, P.ProviderError) as e:
        _say(f"not stored: {e}")
        return False
    finally:
        key = ""
    _say(f"{name} key stored in the keyring (service osint-os, key {P.secret_name(provider_id)}).")
    return True


async def _ollama_tags(url: str) -> httpx.Response:
    async with httpx.AsyncClient(transport=P.ollama_transport(), timeout=5.0, trust_env=False,
                                 follow_redirects=False) as c:
        r = await c.get(url + "/api/tags")
        await r.aread()
        return r


def check_ollama() -> bool:
    url = P.load_config()["ollama_url"]
    try:
        r = asyncio.run(_ollama_tags(url))
        models = [m.get("name") for m in r.json().get("models", [])] if r.status_code == 200 else []
    except P.ProviderError as e:
        _say(f"Ollama at {url} is NOT trusted: {e}")
        return False
    except (httpx.HTTPError, ValueError):
        _say(f"Ollama is not reachable at {url}. Install/start it, then `ollama pull "
             f"{P.PROVIDERS['ollama']['model']}`.")
        return False
    _say(f"Ollama OK at {url}; models: {', '.join(map(str, models)) or '(none pulled yet)'}")
    return True


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or args[0] not in TARGETS:
        _say("usage: osint ai setup claude|codex|grok|ollama")
        return EXIT_USAGE
    target = args[0]
    t = TARGETS[target]
    pid = t["provider"]
    ok = True
    if t["cli"] and (tor_only(t["cli"]) or not install_cli(t["cli"])):
        return EXIT_FAIL                    # no question about a key for a program that is not there
    if pid == "ollama":
        reachable = check_ollama()
        P.set_provider("ollama", enabled=True)
        ok = ok and reachable
    else:
        has_key = bool(P.lookup_key(pid))
        if has_key:
            _say(f"A {P.PROVIDERS[pid]['name']} key is already in the keyring.")
        if t["cli"]:
            _say(_t(f"{CLI_NAMES[target]} does not need an API key, it uses your own account: "
                    "press Enter to skip. A key is only for the chat in Studio.",
                    f"{CLI_NAMES[target]}에는 API 키가 필요 없습니다. 내 계정으로 로그인합니다. "
                    "Enter를 눌러 건너뛰세요.\nAPI 키는 Studio 대화에서만 씁니다."))
        stored = ask_key(pid, optional=bool(t["cli"]) or has_key)
        if stored or has_key:
            P.set_provider(pid, enabled=True)
            _say(f"Studio agent: {pid} enabled (model {P.load_config()['providers'][pid]['model']}; "
                 "change it in Studio or ~/.config/osint-os/ai.toml).")
        elif not t["cli"]:
            ok = False
    problem = gateway_problem(default_socket_path()) if t["cli"] and ok else None
    if problem:
        _say(_t(f"\nPROBLEM: {problem}\nThen run `osint ai {target}`.",
                f"\n문제: {problem}\n그다음 실행하세요: osint ai {target}"))
        return EXIT_FAIL
    if t["cli"] and ok:
        _say(f"\nStart it with `osint ai {target}` (runs as the separate user osint-ai, tools via the "
             f"policy gateway). First start: {t['login']}.\n"
             "Collected data stays in your cases; the agent only sees what the gateway returns, and only "
             "for cases with 'allow external LLM' enabled.")
    return EXIT_OK if ok else EXIT_FAIL


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
