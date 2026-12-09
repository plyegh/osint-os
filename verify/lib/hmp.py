#!/usr/bin/env python3
"""Minimal QEMU HMP client over a unix socket (role 13, verify/).

  hmp.py SOCKET 'command' ['command' ...]   -> runs each HMP command, prints the replies
  hmp.py --png SOCKET OUT.png               -> screendump to PPM, convert to PNG (Pillow),
                                               downscale so the PNG stays <= 300 KB
Only talks to a local unix socket created by boot-test.sh; no network.
"""
import os
import socket
import sys
import tempfile
import time


def _read_until_prompt(s, timeout=30.0):
    s.settimeout(timeout)
    buf = b""
    end = time.time() + timeout
    while time.time() < end:
        try:
            chunk = s.recv(65536)
        except TimeoutError:
            break
        if not chunk:
            break
        buf += chunk
        if buf.rstrip().endswith(b"(qemu)"):
            break
    return buf.decode("utf-8", "replace")


def hmp(sock_path, commands, timeout=30.0):
    out = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(sock_path)
        _read_until_prompt(s, timeout)  # banner
        for cmd in commands:
            s.sendall(cmd.encode() + b"\n")
            out.append(_read_until_prompt(s, timeout))
    return out


def screendump_png(sock_path, png_path, max_bytes=300 * 1024):
    from PIL import Image  # host-side only

    fd, ppm = tempfile.mkstemp(suffix=".ppm", dir=os.path.dirname(os.path.abspath(png_path)))
    os.close(fd)
    try:
        hmp(sock_path, [f"screendump {ppm}"])
        for _ in range(50):  # the dump is written asynchronously
            if os.path.getsize(ppm) > 0:
                break
            time.sleep(0.2)
        time.sleep(0.5)
        img = Image.open(ppm).convert("RGB")
        # share of pixels that are not (near) black: a rough "something is drawn" signal
        small = img.resize((160, 100)).convert("L")
        nonblack = sum(1 for v in small.getdata() if v > 24) / (160 * 100)
        scale = 1.0
        while True:
            im = img if scale == 1.0 else img.resize(
                (max(1, int(img.width * scale)), max(1, int(img.height * scale))))
            im.save(png_path, optimize=True)
            if os.path.getsize(png_path) <= max_bytes or scale < 0.3:
                break
            scale *= 0.8
        return img.size, nonblack
    finally:
        os.unlink(ppm)


def main(argv):
    if len(argv) == 4 and argv[1] == "--png":
        (w, h), nonblack = screendump_png(argv[2], argv[3])
        print(f"{argv[3]} {w}x{h} nonblack={nonblack:.3f}")
        return 0
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 64
    for reply in hmp(argv[1], argv[2:]):
        sys.stdout.write(reply)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
