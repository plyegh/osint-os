"""Minimal, bounded X.509 certificate reader (DER / PEM) for infra modules.

Only what OSINT needs: serial, issuer / subject (CN, O, OU, C), validity, SAN names, a few
flags. It is a *reader of hostile bytes*, not a validator: no signature checks, no chain
building. Every length is bounds-checked against the buffer, nesting is shallow and fixed (we
walk known positions, never recurse on attacker-controlled depth), list sizes are capped and
anything unexpected raises ``CertParseError``. No third-party dependency (CLAUDE.md: no new deps).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field

MAX_DER = 64 * 1024  # real certificates are a few KiB; refuse anything absurd
MAX_SAN = 1000
MAX_RDN = 64

_PEM_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]{1,100000}?)\s*-----END CERTIFICATE-----"
)

# OIDs (DER content bytes)
_OID_CN = bytes.fromhex("550403")
_OID_O = bytes.fromhex("55040a")
_OID_OU = bytes.fromhex("55040b")
_OID_C = bytes.fromhex("550406")
_OID_SAN = bytes.fromhex("551d11")
_OID_BC = bytes.fromhex("551d13")
_ATTR = {_OID_CN: "CN", _OID_O: "O", _OID_OU: "OU", _OID_C: "C"}


class CertParseError(ValueError):
    pass


@dataclass(slots=True)
class CertInfo:
    sha256: str
    sha1: str
    serial: str
    issuer: dict[str, list[str]]
    subject: dict[str, list[str]]
    not_before: str | None
    not_after: str | None
    dns_names: list[str] = field(default_factory=list)
    ip_addresses: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    self_issued: bool = False
    is_ca: bool | None = None

    def dn(self, which: str) -> str:
        d = self.issuer if which == "issuer" else self.subject
        return ", ".join(f"{k}={v}" for k in ("CN", "O", "OU", "C") for v in d.get(k, []))


def _tlv(buf: bytes, off: int, end: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_end) of the TLV at ``off`` (must end before ``end``)."""
    if off + 2 > end:
        raise CertParseError("truncated TLV header")
    tag = buf[off]
    if tag & 0x1F == 0x1F:
        raise CertParseError("multi-byte tags are not supported")
    ln = buf[off + 1]
    p = off + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4:
            raise CertParseError("indefinite or oversized length")
        if p + n > end:
            raise CertParseError("truncated length")
        ln = int.from_bytes(buf[p : p + n], "big")
        p += n
    if p + ln > end:
        raise CertParseError("length exceeds buffer")
    return tag, p, p + ln


def _children(buf: bytes, start: int, end: int, cap: int = 64) -> list[tuple[int, int, int]]:
    out = []
    off = start
    while off < end:
        if len(out) >= cap:
            raise CertParseError("too many elements")
        t, s, e = _tlv(buf, off, end)
        out.append((t, s, e))
        off = e
    return out


def _expect(item: tuple[int, int, int], tag: int, what: str) -> tuple[int, int, int]:
    if item[0] != tag:
        raise CertParseError(f"{what}: unexpected tag 0x{item[0]:02x}")
    return item


def _str(tag: int, raw: bytes) -> str | None:
    if tag in (0x0C, 0x13, 0x16, 0x14, 0x1A):  # UTF8, Printable, IA5, T61, Visible
        s = raw.decode("utf-8", errors="replace") if tag == 0x0C else raw.decode("latin-1")
    elif tag == 0x1E:  # BMPString
        s = raw.decode("utf-16-be", errors="replace")
    else:
        return None
    s = "".join(c for c in s if c.isprintable())
    return s[:300]


def _name(buf: bytes, start: int, end: int) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for rdn in _children(buf, start, end, MAX_RDN):
        _expect(rdn, 0x31, "RDN")
        for atv in _children(buf, rdn[1], rdn[2], 16):
            _expect(atv, 0x30, "AttributeTypeAndValue")
            parts = _children(buf, atv[1], atv[2], 2)
            if len(parts) != 2 or parts[0][0] != 0x06:
                raise CertParseError("bad AttributeTypeAndValue")
            key = _ATTR.get(buf[parts[0][1] : parts[0][2]])
            val = _str(parts[1][0], buf[parts[1][1] : parts[1][2]])
            if key and val:
                lst = out.setdefault(key, [])
                if len(lst) < 10:
                    lst.append(val)
    return out


def _time(tag: int, raw: bytes) -> str | None:
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if tag == 0x17 and re.fullmatch(r"\d{12}Z", s):  # UTCTime YYMMDDHHMMSSZ (RFC 5280 4.1.2.5.1)
        yy = int(s[:2])
        year = 1900 + yy if yy >= 50 else 2000 + yy
        rest = s[2:]
    elif tag == 0x18 and re.fullmatch(r"\d{14}Z", s):  # GeneralizedTime YYYYMMDDHHMMSSZ
        year = int(s[:4])
        rest = s[4:]
    else:
        return None
    return f"{year:04d}-{rest[0:2]}-{rest[2:4]}T{rest[4:6]}:{rest[6:8]}:{rest[8:10]}Z"


def _san(buf: bytes, start: int, end: int, info: CertInfo) -> None:
    seq = _tlv(buf, start, end)
    _expect(seq, 0x30, "SubjectAltName")
    for t, s, e in _children(buf, seq[1], seq[2], MAX_SAN):
        raw = buf[s:e]
        if t == 0x82:  # dNSName [2] IA5String
            v = raw.decode("latin-1")
            if v.isprintable() and len(v) <= 253:
                info.dns_names.append(v)
        elif t == 0x87 and len(raw) in (4, 16):  # iPAddress [7]
            info.ip_addresses.append(str(ipaddress.ip_address(raw)))
        elif t == 0x81:  # rfc822Name [1]
            v = raw.decode("latin-1")
            if v.isprintable() and len(v) <= 320:
                info.emails.append(v)


def _extensions(buf: bytes, start: int, end: int, info: CertInfo) -> None:
    outer = _tlv(buf, start, end)
    _expect(outer, 0x30, "Extensions")
    for ext in _children(buf, outer[1], outer[2], 64):
        _expect(ext, 0x30, "Extension")
        parts = _children(buf, ext[1], ext[2], 3)
        if not parts or parts[0][0] != 0x06:
            raise CertParseError("bad Extension")
        oid = buf[parts[0][1] : parts[0][2]]
        val = parts[-1]
        if val[0] != 0x04:
            raise CertParseError("extension value is not an OCTET STRING")
        if oid == _OID_SAN:
            _san(buf, val[1], val[2], info)
        elif oid == _OID_BC:
            bc = _tlv(buf, val[1], val[2])
            inner = _children(buf, bc[1], bc[2], 2)
            info.is_ca = bool(inner and inner[0][0] == 0x01 and buf[inner[0][1] : inner[0][2]] != b"\x00")


def parse_der(der: bytes) -> CertInfo:
    """Parse a DER certificate. Raises CertParseError on anything malformed."""
    if not isinstance(der, (bytes, bytearray)) or not 0 < len(der) <= MAX_DER:
        raise CertParseError("certificate missing or too large")
    der = bytes(der)
    cert = _expect(_tlv(der, 0, len(der)), 0x30, "Certificate")
    if cert[2] != len(der):
        raise CertParseError("trailing data after certificate")
    top = _children(der, cert[1], cert[2], 3)
    if len(top) != 3:
        raise CertParseError("Certificate must have 3 elements")
    tbs = _expect(top[0], 0x30, "TBSCertificate")
    f = _children(der, tbs[1], tbs[2], 12)
    i = 1 if f and f[0][0] == 0xA0 else 0  # [0] EXPLICIT version
    if len(f) < i + 6:
        raise CertParseError("TBSCertificate too short")
    serial = _expect(f[i], 0x02, "serialNumber")
    issuer = _expect(f[i + 2], 0x30, "issuer")
    validity = _expect(f[i + 3], 0x30, "validity")
    subject = _expect(f[i + 4], 0x30, "subject")
    times = _children(der, validity[1], validity[2], 2)
    if len(times) != 2:
        raise CertParseError("bad validity")
    info = CertInfo(
        sha256=hashlib.sha256(der).hexdigest(),
        sha1=hashlib.sha1(der, usedforsecurity=False).hexdigest(),
        serial=der[serial[1] : serial[2]].hex()[:128],
        issuer=_name(der, issuer[1], issuer[2]),
        subject=_name(der, subject[1], subject[2]),
        not_before=_time(times[0][0], der[times[0][1] : times[0][2]]),
        not_after=_time(times[1][0], der[times[1][1] : times[1][2]]),
        self_issued=der[issuer[1] : issuer[2]] == der[subject[1] : subject[2]],
    )
    for t, s, e in f[i + 6 :]:
        if t == 0xA3:  # [3] EXPLICIT extensions
            _extensions(der, s, e, info)
    return info


def pem_to_der(data: bytes) -> bytes:
    """First certificate of a PEM document (or the input itself if it already looks like DER)."""
    if data[:1] == b"\x30":
        return data
    m = _PEM_RE.search(data[: MAX_DER * 2])
    if not m:
        raise CertParseError("no PEM certificate found")
    try:
        der = base64.b64decode(b"".join(m.group(1).split()), validate=True)
    except (binascii.Error, ValueError) as e:
        raise CertParseError("bad base64 in PEM") from e
    return der


def parse_cert(data: bytes) -> CertInfo:
    return parse_der(pem_to_der(data))
