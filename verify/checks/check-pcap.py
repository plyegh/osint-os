#!/usr/bin/env python3
"""What the guest told the network during a boot (role 13): check-pcap.py [--strict] CAPTURE.pcap

Prints PASS|FAIL|INFO <id> <detail>. FAIL when a DHCP request carries a host name (option 12), a
client FQDN (option 81; DHCPv6 option 39) or a vendor class (option 60; DHCPv6 option 16), and when
no DHCP request was seen: then nothing was checked.
--strict (leak-test.sh: tor-strict without Tor): every packet that is not ARP, DHCP or IPv6 neighbour
discovery is a FAIL, as is a frame that cannot be read; no DHCP request is fine.
Untrusted input: bounds-checked, size-capped, nothing is executed. Exit 1 on FAIL, 2 when the file is no Ethernet capture."""
import argparse
import ipaddress
import struct
import sys
from collections import Counter

MAX = 64 * 1024 * 1024
ROUTER = (b"\x52\x55\x0a", b"\x52\x56\x00")  # QEMU's user network, IPv4 and IPv6; the address of the guest is random


def packets(raw):
    """Frames of a classic little-endian Ethernet pcap (what QEMU's filter-dump writes)."""
    if len(raw) < 24 or struct.unpack_from("<I", raw)[0] != 0xA1B2C3D4 or struct.unpack_from("<I", raw, 20)[0] != 1:
        raise ValueError("not a little-endian Ethernet pcap")
    pos = 24
    while pos + 16 <= len(raw):
        size = struct.unpack_from("<I", raw, pos + 8)[0]
        yield raw[pos + 16:pos + 16 + size]
        pos += 16 + size


def udp(frame):
    """(source port, destination port, payload) of an unfragmented UDP packet, or None."""
    if len(frame) < 42:
        return None
    kind = frame[12:14]
    if kind == b"\x08\x00" and frame[23] == 17:
        at = 14 + (frame[14] & 15) * 4
    elif kind == b"\x86\xdd" and frame[20] == 17:
        at = 54
    else:
        return None
    if len(frame) < at + 8:
        return None
    sport, dport = struct.unpack_from(">HH", frame, at)
    return sport, dport, frame[at + 8:]


def options(data, pos, wide):
    """{code: value} of DHCPv4 (1-byte) or DHCPv6 (2-byte code and length) options."""
    out = {}
    while pos < len(data):
        if wide:
            if pos + 4 > len(data):
                break
            code, size = struct.unpack_from(">HH", data, pos)
            pos += 4
        else:
            code = data[pos]
            if code == 255:
                break
            if code == 0:
                pos += 1
                continue
            if pos + 2 > len(data):
                break
            size = data[pos + 1]
            pos += 2
        out[code] = data[pos:pos + size]
        pos += size
    return out


def check(raw):
    seen, bad = 0, []
    for frame in packets(raw):
        got = udp(frame)
        if not got:
            continue
        _, dport, data = got
        if dport == 67 and len(data) > 240:
            opts, names = options(data, 240, False), {12: "host name", 81: "client FQDN", 60: "vendor class"}
        elif dport == 547 and len(data) > 4:
            opts, names = options(data, 4, True), {39: "DHCPv6 client FQDN", 16: "DHCPv6 vendor class"}
        else:
            continue
        seen += 1
        bad += [f"{names[c]} {opts[c][:40]!r}" for c in names if c in opts]
    return seen, sorted(set(bad))


def kind(frame):
    """What a frame of the guest is; None = belongs to getting an address."""
    if len(frame) < 14:
        return "short frame"
    ether, ip = frame[12:14], frame[14:]
    if ether == b"\x08\x06":
        return None
    if ether == b"\x08\x00" and len(ip) >= 20:
        proto, dest, at = ip[9], ipaddress.ip_address(ip[16:20]), (ip[0] & 15) * 4
    elif ether == b"\x86\xdd" and len(ip) >= 40:
        proto, dest, at = ip[6], ipaddress.ip_address(ip[24:40]), 40
        if proto == 0 and len(ip) >= 48:  # hop-by-hop header of multicast listener reports
            proto, at = ip[40], 48 + ip[41] * 8
    else:
        return f"ethertype {ether.hex()}"
    data = ip[at:]
    if proto in (6, 17) and len(data) >= 4:
        port = struct.unpack_from(">H", data, 2)[0]
        if proto == 17 and port == (67 if dest.version == 4 else 547):
            return None
        return f"{'TCP' if proto == 6 else 'UDP'} to {dest} port {port}"
    if proto == 58 and data[:1] and data[0] in (131, 132, 133, 135, 136, 143):
        return None
    return f"IP protocol {proto} to {dest}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("capture")
    a = ap.parse_args()
    with open(a.capture, "rb") as f:
        raw = f.read(MAX)
    try:
        if a.strict:
            sent = [frame for frame in packets(raw) if frame[6:9] not in ROUTER]
            leaks = Counter(k for k in map(kind, sent) if k)
            for what, n in leaks.most_common(20):
                print(f"FAIL net.leak {n} x {what}")
            if not leaks:
                print(f"PASS net.leak {len(sent)} frame(s) from the guest: only ARP, DHCP, neighbour discovery")
            return 1 if leaks else 0
        seen, bad = check(raw)
    except ValueError as e:
        print(f"FAIL net.capture {e}")
        return 2
    if bad:
        print(f"FAIL net.dhcp_identity {seen} DHCP request(s) carry: {', '.join(bad)}")
        return 1
    if not seen:
        print("FAIL net.dhcp_identity no DHCP request captured: nothing was checked")
        return 1
    print(f"PASS net.dhcp_identity {seen} DHCP request(s), no host name, FQDN or vendor class")
    return 0


if __name__ == "__main__":
    sys.exit(main())
