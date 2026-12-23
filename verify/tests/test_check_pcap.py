"""Offline tests of checks/check-pcap.py with hand-made captures: python3 -m pytest verify/tests"""
import struct
import subprocess
import sys
from pathlib import Path

import pytest

CHECK = Path(__file__).parents[1] / "checks" / "check-pcap.py"
GUEST, ROUTER = b"\x02\x01\x02\x03\x04\x05", b"\x52\x55\x0a\x00\x02\x02"


def v4(proto, dest, data, src=GUEST):
    head = bytes([0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0, 10, 0, 2, 15]) + bytes(dest)
    return ROUTER + src + b"\x08\x00" + head + data


def v6(proto, data):
    return ROUTER + GUEST + b"\x86\xdd" + bytes([0x60, 0, 0, 0, 0, 0, proto, 255]) + b"\xfe\x80" + bytes(14) + b"\xff\x02" + bytes(14) + data


def ports(dst, data=b""):
    return struct.pack(">HHHH", 40000, dst, 8 + len(data), 0) + data


def dhcp(options):
    return v4(17, (255, 255, 255, 255), ports(67, bytes(240) + options + b"\xff"))


def run(tmp_path, frames, *args):
    f = tmp_path / "c.pcap"
    f.write_bytes(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
                  + b"".join(struct.pack("<IIII", 0, 0, len(x), len(x)) + x for x in frames))
    p = subprocess.run([sys.executable, "-I", str(CHECK), *args, str(f)], capture_output=True, text=True, timeout=30, check=False)
    return p.returncode, p.stdout


ADDRESSING = [ROUTER + GUEST + b"\x08\x06" + bytes(28), dhcp(b"\x35\x01\x01"), v6(58, b"\x87" + bytes(23)),
              v6(0, b"\x3a\x00\x05\x02\x00\x00\x01\x00" + b"\x8f" + bytes(27)), v6(17, ports(547, bytes(8)))]


def test_strict_allows_only_addressing(tmp_path):
    assert run(tmp_path, ADDRESSING, "--strict")[0] == 0
    assert run(tmp_path, [], "--strict")[0] == 0


@pytest.mark.parametrize("frame", [
    v4(17, (10, 0, 2, 3), ports(53)), v4(6, (192, 0, 2, 1), ports(443) + bytes(12)), v4(1, (10, 0, 2, 2), b"\x08" + bytes(7)),
    v6(58, b"\x80" + bytes(7)), v6(17, ports(53)), v4(2, (224, 0, 0, 22), bytes(8)), ROUTER + GUEST + b"\x88\xcc", b"\x00" * 6])
def test_strict_reports_anything_else(tmp_path, frame):
    rc, out = run(tmp_path, [*ADDRESSING, frame], "--strict")
    assert rc == 1 and "FAIL net.leak" in out


def test_strict_ignores_the_router(tmp_path):
    assert run(tmp_path, [ROUTER + b"\x52\x56\x00\x00\x00\x02" + v6(58, b"\x86" + bytes(15))[12:]], "--strict")[0] == 0
    assert run(tmp_path, [v4(17, (10, 0, 2, 15), ports(68), src=ROUTER)], "--strict")[0] == 0


def test_dhcp_identity(tmp_path):
    assert run(tmp_path, ADDRESSING)[0] == 0
    assert run(tmp_path, [dhcp(b"\x0c\x05osint")])[0] == 1
    assert run(tmp_path, [])[0] == 1  # nothing captured is not a pass
