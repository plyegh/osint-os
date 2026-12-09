"""Input type detection: returns ranked candidates ``[(type, normalised value), ...]``."""
from __future__ import annotations

import ipaddress
import re

from .entities import InvalidEntity, normalize

_MAX_INPUT = 4096
_URL_RE = re.compile(r"^(?i:https?)://\S+$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ASN_RE = re.compile(r"^(?i:AS)\s?\d{1,10}$")
_HASH_LENGTHS = {32: "md5", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_BTC_LEGACY_RE = re.compile(r"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$")
_BTC_BECH32_RE = re.compile(r"^(?i:bc1)[ac-hj-np-z02-9]{11,71}$")
_ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_GEO_RE = re.compile(r"^-?\d{1,2}(?:\.\d+)?\s*,\s*-?\d{1,3}(?:\.\d+)?$")
_PHONE_RE = re.compile(r"^\+?[\d\s().\-]{7,24}$")
_DOMAIN_HINT_RE = re.compile(r"^[^\s/@:]+\.[^\s/@:]+$")


def _try(type_: str, value: str) -> tuple[str, str] | None:
    try:
        return type_, normalize(type_, value)
    except InvalidEntity:
        return None


def detect(text: str) -> list[dict[str, str]]:
    """Ranked candidates, best first. Never raises for odd input; empty list for empty input."""
    v = str(text).strip()
    if not v or len(v) > _MAX_INPUT:
        return []
    cands: list[tuple[str, str] | None] = []
    if _URL_RE.match(v):
        cands.append(_try("url", v))
    if _EMAIL_RE.match(v):
        cands.append(_try("email", v))
    try:
        ipaddress.ip_address(v)
        cands.append(_try("ip", v))
    except ValueError:
        pass
    if "/" in v and not _URL_RE.match(v):
        try:
            ipaddress.ip_network(v, strict=False)
            cands.append(_try("netblock", v))
        except ValueError:
            pass
    if _ASN_RE.match(v):
        cands.append(_try("asn", v.replace(" ", "")))
    if _ETH_RE.match(v) or _BTC_BECH32_RE.match(v) or _BTC_LEGACY_RE.match(v):
        cands.append(_try("crypto_address", v))
    if _HEX_RE.match(v) and len(v) in _HASH_LENGTHS:
        cands.append(_try("hash", v))
    if _GEO_RE.match(v):
        cands.append(_try("geo", v))
    if _PHONE_RE.match(v) and sum(c.isdigit() for c in v) >= 7 and not _GEO_RE.match(v):
        cands.append(_try("phone", v))
    if _DOMAIN_HINT_RE.match(v) and not any(c and c[0] in ("ip", "geo") for c in cands):
        cands.append(_try("domain", v))
    cands.append(_try("username", v))
    cands.append(_try("keyword", v))
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for c in cands:
        if c is not None and c not in seen:
            seen.add(c)
            out.append({"type": c[0], "value": c[1]})
    return out
