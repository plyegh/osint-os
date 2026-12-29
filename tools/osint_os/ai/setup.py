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
from .gatewayd import default_socket_path

SUDO = "/usr/bin/sudo"   # absolute: never resolve sudo through $PATH

LOCKS = Path(os.environ.get("OSINT_AI_CLI_LOCKS", "/usr/share/osint-os/ai-clis"))
CLI_ROOT = Path("/opt/osint-os/ai-clis")
INSTALL_HELPER = "/usr/lib/osint-os/ai/install-cli"
NET_MODE_FILE = "/run/osint-os/net-mode"
TARGETS = {
    "claude": {"provider": "anthropic", "cli": "claude", "package": "@anthropic-ai/claude-code",
               "login": "inside Claude Code type /login (or use an Anthropic Console API key)"},
    "codex": {"provider": "openai", "cli": "codex", "package": "@openai/codex",
              "login": "inside Codex choose 'Sign in with ChatGPT' or run `codex login`"},
    "grok": {"provider": "xai", "cli": None},
    "ollama": {"provider": "ollama", "cli": None},
}
EXIT_OK, EXIT_USAGE, EXIT_FAIL = 0, 2, 1


def _say(msg: str) -> None:
    print(msg, file=sys.stderr)


def _t(en: str, ko: str) -> str:
    """The sentences a first start depends on, in the language of the system."""
    lang = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or ""
    return ko if lang.startswith("ko") else en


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
        _say(f"{cli}: pinned version {pinned_version(cli)} already installed.")
        return True
    if not (LOCKS / cli / "package-lock.json").is_file():
        _say(f"{cli}: lockfile missing in {LOCKS / cli} (image incomplete)")
        return False
    sudo = SUDO
    if not Path(sudo).is_file() or not Path(INSTALL_HELPER).is_file():
        _say(f"{cli}: cannot install (sudo or {INSTALL_HELPER} missing)")
        return False
    if not sys.stdin.isatty():
        _say(f"{cli}: installation needs your password; run `osint ai setup {cli}` in a terminal")
        return False
    package = f"{TARGETS[cli]['package']}@{pinned_version(cli)}"
    _say(_t(f"Installing {package} (about 100 MB, checked against its pinned hash). "
            "sudo will ask for your password.",
            f"{package}를 설치합니다. 약 100MB를 내려받고 해시를 확인합니다. 로그인 비밀번호를 입력하세요."))
    rc = subprocess.run([sudo, INSTALL_HELPER, cli], check=False).returncode  # nosec B603
    if rc != 0 or not cli_installed(cli):
        _say(_t(f"{cli} was not installed (exit {rc}). The reason is in the lines above.",
                f"{cli}를 설치하지 못했습니다(종료 코드 {rc}). 이유는 바로 위에 나와 있습니다."))
        return False
    return True


def ask_key(provider_id: str, *, optional: bool) -> bool:
    name = P.PROVIDERS[provider_id]["name"]
    if not sys.stdin.isatty():
        _say("No terminal: add the key in OSINT Studio -> Settings -> AI instead.")
        return False
    hint = " (Enter to skip)" if optional else ""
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
        stored = ask_key(pid, optional=bool(t["cli"]) or has_key)
        if stored or has_key:
            P.set_provider(pid, enabled=True)
            _say(f"Studio agent: {pid} enabled (model {P.load_config()['providers'][pid]['model']}; "
                 "change it in Studio or ~/.config/osint-os/ai.toml).")
        elif not t["cli"]:
            ok = False
    problem = gateway_problem(default_socket_path()) if t["cli"] and ok else None
    if problem:
        _say(f"\nPROBLEM: {problem}\nThen run `osint ai {target}`.")
        return EXIT_FAIL
    if t["cli"] and ok:
        _say(f"\nStart it with `osint ai {target}` (runs as the separate user osint-ai, tools via the "
             f"policy gateway). First start: {t['login']}.\n"
             "Collected data stays in your cases; the agent only sees what the gateway returns, and only "
             "for cases with 'allow external LLM' enabled.")
    return EXIT_OK if ok else EXIT_FAIL


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
