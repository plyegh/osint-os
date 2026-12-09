"""API keys from the OS keyring (libsecret) via ``secret-tool``. Values are never logged."""
from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404 - argv list only, no shell

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


def lookup_secret(name: str, *, timeout: float = 10.0) -> str | None:
    if not _NAME_RE.fullmatch(name):
        raise ValueError(f"invalid secret name {name!r}")
    tool = shutil.which("secret-tool")
    if tool is None:
        return None
    try:
        proc = subprocess.run(  # nosec B603 - fixed argv, validated name, no shell
            [tool, "lookup", "service", "osint-os", "key", name],
            capture_output=True, timeout=timeout, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    value = proc.stdout.decode("utf-8", errors="replace").rstrip("\r\n")
    return value or None
