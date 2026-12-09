"""Human-in-the-loop confirmation for approvals and ``--active`` runs.

Desktop session ($DISPLAY / $WAYLAND_DISPLAY + zenity): a modal question dialog (cannot be
answered from a pipe). Otherwise an interactive TTY on both stdin and stdout is required and
the user must type a challenge string. No human reachable -> refuse.
"""
from __future__ import annotations

import hmac
import os
import re
import shutil
import subprocess  # nosec B404 - argv list only
import sys
from collections.abc import Callable

# C0/C1 controls (except \t \n), line/paragraph separators, bidi embeddings/overrides/isolates
_BIDI = [0x2028, 0x2029, *range(0x202A, 0x202F), *range(0x2066, 0x206A)]
_CTRL = [*range(0x00, 0x09), *range(0x0B, 0x20), *range(0x7F, 0xA0), *_BIDI]
_CTRL_RE = re.compile("[" + re.escape("".join(map(chr, _CTRL))) + "]")


def sanitize(text: str, limit: int = 2000) -> str:
    """Strip control / bidi characters (terminal escape and spoofing protection)."""
    s = _CTRL_RE.sub("?", str(text))
    return s if len(s) <= limit else s[:limit] + "…"


def has_display() -> bool:
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def has_tty() -> bool:
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def confirm_dialog(title: str, text: str, *, ok_label: str = "Approve", timeout: float = 600) -> bool:
    zenity = shutil.which("zenity")
    if zenity is None:
        raise FileNotFoundError("zenity not installed")
    argv = [zenity, "--question", "--no-markup", "--width=560", f"--title={sanitize(title, 120)}",
            f"--text={sanitize(text)}", f"--ok-label={ok_label}", "--cancel-label=Cancel"]
    try:
        proc = subprocess.run(argv, check=False, timeout=timeout, stdin=subprocess.DEVNULL,  # nosec B603
                              capture_output=True)
    except subprocess.TimeoutExpired:
        return False
    return proc.returncode == 0


def confirm_typed(text: str, expected: str, *, prompt_fn: Callable[[str], str] | None = None) -> bool:
    print(sanitize(text), file=sys.stderr)
    try:
        answer = (prompt_fn or input)(f"Type '{expected}' to confirm: ")
    except EOFError:
        return False
    return hmac.compare_digest(answer.strip().encode(), expected.encode())


def human_confirm(title: str, text: str, challenge: str, *, ok_label: str = "Approve") -> bool | None:
    """True/False = the human answered; None = no human reachable (caller must refuse)."""
    if has_display() and shutil.which("zenity"):
        return confirm_dialog(title, text, ok_label=ok_label)
    if has_tty():
        return confirm_typed(f"{title}\n{text}", challenge)
    return None
