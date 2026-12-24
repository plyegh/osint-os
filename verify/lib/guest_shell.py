#!/usr/bin/env python3
"""Run a script in the guest's test-only root shell on the second serial port (role 13, verify/).

  guest_shell.py SOCKET TIMEOUT <script      prints the script's output; exit 1 on a timeout

The shell is systemd's debug shell (systemd.debug_shell=ttyS1), which only leak-test.sh switches on.
Local unix socket only; no network.
"""
import base64
import os
import re
import socket
import sys
import time


def main():
    script, limit = base64.b64encode(sys.stdin.buffer.read()).decode(), float(sys.argv[2])
    tag = os.urandom(6).hex()
    s = socket.socket(socket.AF_UNIX)
    s.connect(sys.argv[1])
    s.settimeout(1)
    s.sendall(b"\x03\n")
    time.sleep(0.5)
    s.sendall(b"stty -echo cols 500; : >/run/.leak-test\n")
    time.sleep(0.7)
    for i in range(0, len(script), 200):  # the line buffer of the terminal is short
        s.sendall(f"printf %s '{script[i:i + 200]}' >>/run/.leak-test\n".encode())
        time.sleep(0.2)
    s.sendall(f"echo BEG''IN{tag}; base64 -d /run/.leak-test | bash 2>&1; echo EN''D{tag}\n".encode())
    seen, end = b"", time.monotonic() + limit
    while time.monotonic() < end and f"END{tag}".encode() not in seen:
        try:
            data = s.recv(65536)
        except TimeoutError:
            continue
        if not data:
            break
        seen += data
    text = seen.decode("utf-8", "replace").replace("\r", "")
    m = re.search(f"BEGIN{tag}\n(.*?)END{tag}", text, re.DOTALL)
    print(m.group(1) if m else text, end="")
    return 0 if m else 1


if __name__ == "__main__":
    sys.exit(main())
