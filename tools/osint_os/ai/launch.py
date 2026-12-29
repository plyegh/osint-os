"""``osint ai claude|codex``: start a pinned AI CLI as the unprivileged user ``osint-ai``.

Execs ``sudo -u osint-ai /usr/lib/osint-os/ai/launch <name>`` (the only sudoers rule for
osint-ai). The launcher scrubs the environment, sets HOME=/var/lib/osint-ai and points the
CLI's MCP server at the investigator's gateway socket. To be wired into ``osint_os.cli`` by ⑤:
``osint ai claude|codex`` -> ``osint_os.ai.launch.main([name])``.
"""
from __future__ import annotations

import os
import sys

from ..core.case import NAME_RE
from . import setup
from .client import gateway_problem
from .gatewayd import default_socket_path

SUDO = "/usr/bin/sudo"   # absolute: never resolve sudo through $PATH

LAUNCHER = "/usr/lib/osint-os/ai/launch"
AI_USER = "osint-ai"
NAMES = ("claude", "codex")


def argv_for(name: str, case: str = "") -> list[str]:
    if name not in NAMES:
        raise ValueError(f"unknown AI CLI {name!r} (claude|codex)")
    if case and not NAME_RE.fullmatch(case):
        raise ValueError("invalid case name")
    sudo = SUDO
    return [sudo, "-u", AI_USER, "--", LAUNCHER, name, *([case] if case else [])]


def main(argv: list[str] | None = None, case: str = "") -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or args[0] not in NAMES:
        print("usage: osint ai claude|codex", file=sys.stderr)
        return 2
    if setup.tor_only(args[0]):
        return 1
    problem = gateway_problem(default_socket_path())
    if problem:
        print(f"osint: {problem}", file=sys.stderr)
        return 1
    # first start: download it now
    if not (setup.CLI_ROOT / args[0]).is_dir() and not setup.install_cli(args[0]):
        return 1
    if setup.read_net_mode(setup.NET_MODE_FILE) == "tor":
        print(setup._t(f"Note: {args[0]} connects without Tor. Its company sees your real IP address.",
                       f"참고: {args[0]}는 Tor를 거치지 않습니다. "
                       "AI 회사에는 실제 IP 주소가 보입니다."), file=sys.stderr)
    argv_ = argv_for(args[0], case)
    os.execv(argv_[0], argv_)  # nosec B606 - fixed argv, validated name, no shell
    return 0  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
