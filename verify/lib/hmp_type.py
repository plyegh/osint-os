#!/usr/bin/env python3
"""Type text / press keys in a QEMU guest through HMP `sendkey` (role 13, verify/).

  hmp_type.py SOCKET --keys ctrl-alt-t ret ...     press key combos (HMP qcode syntax)
  hmp_type.py SOCKET --text 'osint --version'      type text (US layout), no Enter
  hmp_type.py SOCKET --text-env VAR                type $VAR (secrets: never printed)
Local unix socket only; no network.
"""
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hmp import _read_until_prompt

PLAIN = {
    " ": "spc", "-": "minus", "=": "equal", "[": "bracket_left", "]": "bracket_right",
    ";": "semicolon", "'": "apostrophe", "`": "grave_accent", "\\": "backslash", ",": "comma",
    ".": "dot", "/": "slash", "\n": "ret", "\t": "tab",
}
SHIFTED = {
    "_": "minus", "+": "equal", "{": "bracket_left", "}": "bracket_right", ":": "semicolon",
    '"': "apostrophe", "~": "grave_accent", "|": "backslash", "<": "comma", ">": "dot",
    "?": "slash", "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7",
    "*": "8", "(": "9", ")": "0",
}


def key_for(ch):
    if "a" <= ch <= "z" or "0" <= ch <= "9":
        return ch
    if "A" <= ch <= "Z":
        return "shift-" + ch.lower()
    if ch in PLAIN:
        return PLAIN[ch]
    if ch in SHIFTED:
        return "shift-" + SHIFTED[ch]
    raise ValueError(f"cannot type {ch!r}")


def send(sock_path, keys, delay=0.08):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(sock_path)
        _read_until_prompt(s, 10)
        for k in keys:
            s.sendall(f"sendkey {k} 60\n".encode())
            _read_until_prompt(s, 10)
            time.sleep(delay)


def main(argv):
    if len(argv) < 4:
        print(__doc__, file=sys.stderr)
        return 64
    sock, mode, rest = argv[1], argv[2], argv[3:]
    if mode == "--keys":
        send(sock, rest, delay=0.3)
    elif mode == "--text":
        send(sock, [key_for(c) for c in " ".join(rest)])
    elif mode == "--text-env":
        send(sock, [key_for(c) for c in os.environ[rest[0]]])
    else:
        print(__doc__, file=sys.stderr)
        return 64
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
