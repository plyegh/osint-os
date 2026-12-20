#!/usr/bin/env python3
"""Drive a QEMU serial console over a local unix socket (role 13, verify/).

  serial_drive.py SOCKET LOG SCRIPT.json

SCRIPT.json is a list of steps, run in order:
  {"expect": "regex", "timeout": 600}          wait until the regex matches new output
  {"send": "text\\n"}                            write text (\\n -> Enter)
  {"send_secret_env": "VAR"}                     write $VAR + "\\n" (never logged)
  {"sleep": 5}
  {"mark": "name"}                               log a marker line with the elapsed time
Every byte received is appended to LOG (secrets sent are never echoed by the guest's prompts
used here: cryptsetup askpass, login, sudo). Exit 0 when all steps passed, 1 on a timeout
(the failing step is printed), 2 on a setup error. Local unix socket only; no network.
"""
import json
import os
import re
import socket
import sys
import time


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    sock_path, log_path, script_path = argv[1:]
    with open(script_path, encoding="utf-8") as f:
        steps = json.load(f)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    for _ in range(60):
        try:
            s.connect(sock_path)
            break
        except OSError:
            time.sleep(1)
    else:
        print("serial_drive: cannot connect", file=sys.stderr)
        return 2
    s.settimeout(1.0)
    t0 = time.time()
    buf = ""  # output since the last matched expect
    with open(log_path, "a", encoding="utf-8", errors="replace") as log:

        def pump():
            nonlocal buf
            try:
                data = s.recv(65536)
            except TimeoutError:
                return True
            if not data:
                return False
            text = data.decode("utf-8", "replace")
            log.write(text)
            log.flush()
            buf += text
            if len(buf) > 1_000_000:
                buf = buf[-500_000:]
            return True

        for i, st in enumerate(steps):
            if "expect" in st:
                rx = re.compile(st["expect"])
                end = time.time() + float(st.get("timeout", 600))
                while True:
                    m = rx.search(buf)
                    if m:
                        buf = buf[m.end():]
                        break
                    if time.time() > end:
                        print(f"serial_drive: step {i} timed out: expect {st['expect']!r}", file=sys.stderr)
                        return 1
                    if not pump():
                        print(f"serial_drive: connection closed at step {i}", file=sys.stderr)
                        return 1
            elif "send" in st:
                s.sendall(st["send"].encode())
            elif "send_secret_env" in st:
                s.sendall(os.environ[st["send_secret_env"]].encode() + b"\n")
            elif "sleep" in st:
                end = time.time() + float(st["sleep"])
                while time.time() < end:
                    pump()
            elif "mark" in st:
                log.write(f"\n[serial_drive {time.time() - t0:7.1f}s] {st['mark']}\n")
                log.flush()
                print(f"[serial_drive {time.time() - t0:7.1f}s] {st['mark']}", flush=True)
        # drain a little so the log has the tail
        end = time.time() + 3
        while time.time() < end:
            pump()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
