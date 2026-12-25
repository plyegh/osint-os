"""Entity / relation / evidence model — BINDING CONTRACT (owner: ① architect).

See docs/contracts/entities.md. Changing anything here requires a contract change PR by ①.
Everything collected from the outside world is *untrusted data*: it is never interpreted as
instructions (by the AI gateway) and never passed to a shell.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Literal, Union
from urllib.parse import urlsplit, urlunsplit

EntityType = Literal[
    "domain", "ip", "netblock", "asn", "url", "email", "username", "account",
    "person", "organization", "phone", "certificate", "technology", "file",
    "image", "geo", "hash", "crypto_address", "keyword", "aircraft", "vessel",
]
ENTITY_TYPES: frozenset[str] = frozenset(EntityType.__args__)  # type: ignore[attr-defined]

RelationKind = Literal[
    "resolves_to",      # domain -> ip
    "subdomain_of",     # domain -> domain
    "mail_handled_by",  # domain -> domain (MX)
    "name_server",      # domain -> domain (NS)
    "belongs_to",       # ip -> netblock/asn, netblock -> asn, account -> person
    "registered_by",    # domain/ip -> organization/email/person (RDAP/WHOIS)
    "issued_for",       # certificate -> domain
    "links_to",         # url/domain -> url/domain
    "hosted_on",        # url -> domain
    "has_account",      # username/email -> account
    "has_email",        # domain/person/organization -> email
    "uses_technology",  # domain/url -> technology
    "mentions",         # any -> any (found in text)
    "located_at",       # any -> geo
    "same_as",          # any -> any (analyst/merge)
    "derived_from",     # file/image -> url, hash -> file
    "archived_as",      # url -> url (Wayback snapshot)
]
RELATION_KINDS: frozenset[str] = frozenset(RelationKind.__args__)  # type: ignore[attr-defined]

Level = Literal["passive", "direct", "active"]
"""passive: only third-party sources, the target never sees us.
direct:  ordinary requests to the target itself (like a browser visit) — no scanning.
active:  scanning / brute force / anything intrusive. Needs --active + case scope (+ human
         approval when requested by an AI agent)."""
LEVEL_ORDER: dict[str, int] = {"passive": 0, "direct": 1, "active": 2}

_USERNAME_RE = re.compile(r"^[\w.\-]{1,64}$", re.UNICODE)
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}$")


class InvalidEntity(ValueError):
    """Raised when a value cannot be normalised for its declared type."""


def _norm_domain(v: str) -> str:
    v = v.strip().rstrip(".").lower()
    if v.startswith("*."):
        v = v[2:]
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError as e:  # pragma: no cover - defensive
        raise InvalidEntity(f"bad domain: {v!r}") from e
    if not re.fullmatch(r"(?=.{1,253}$)([a-z0-9_]([a-z0-9_\-]{0,61}[a-z0-9])?\.)+[a-z0-9\-]{2,63}", v):
        raise InvalidEntity(f"bad domain: {v!r}")
    return v


def _norm_url(v: str) -> str:
    v = v.strip()
    try:
        p = urlsplit(v)
        port = p.port
    except ValueError as e:         # unbalanced [ ], port out of range
        raise InvalidEntity(f"bad url: {v!r}") from e
    if p.scheme.lower() not in ("http", "https") or not p.hostname:
        raise InvalidEntity(f"bad url: {v!r}")
    host = _norm_domain(p.hostname) if not _is_ip(p.hostname) else str(ipaddress.ip_address(p.hostname))
    if ":" in host:
        host = f"[{host}]"          # IPv6
    netloc = host + (f":{port}" if port else "")
    return urlunsplit((p.scheme.lower(), netloc, p.path or "/", p.query, ""))


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _norm_aircraft(v: str) -> str:
    m = re.fullmatch(r"(?i)(?:(?:icao|hex)\s*:?\s*)?([0-9a-f]{6})", v)
    if not m:
        raise InvalidEntity(f"bad aircraft (expected the 6-digit ICAO hex address): {v!r}")
    return m[1].lower()


def _norm_vessel(v: str) -> str:
    """``mmsi``: 9 digits, or an IMO number: 7 digits with a valid check digit, ``imo`` in front or not."""
    if m := re.fullmatch(r"(?i)(?:mmsi\s*:?\s*)?([0-9]{9})", v):
        return m[1]
    m = re.fullmatch(r"(?i)(?:imo\s*:?\s*)?([0-9]{7})", v)
    if not m or sum(int(c) * w for c, w in zip(m[1][:6], range(7, 1, -1), strict=True)) % 10 != int(m[1][6]):
        raise InvalidEntity(f"bad vessel (expected an MMSI of 9 digits or an IMO number of 7 digits): {v!r}")
    return f"imo:{m[1]}"


def normalize(type_: str, value: str) -> str:
    """Canonical form used for de-duplication and entity ids."""
    if type_ not in ENTITY_TYPES:
        raise InvalidEntity(f"unknown entity type {type_!r}")
    value = unicodedata.normalize("NFC", str(value)).strip()
    if not value or len(value) > 4096:
        raise InvalidEntity("empty or oversized value")
    if type_ == "domain":
        return _norm_domain(value)
    if type_ == "ip":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as e:
            raise InvalidEntity(f"bad ip: {value!r}") from e
    if type_ == "netblock":
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError as e:
            raise InvalidEntity(f"bad netblock: {value!r}") from e
    if type_ == "asn":
        m = re.fullmatch(r"(?i)(?:AS)?(\d{1,10})", value)
        if not m:
            raise InvalidEntity(f"bad asn: {value!r}")
        return f"AS{int(m.group(1))}"
    if type_ == "url":
        return _norm_url(value)
    if type_ == "email":
        value = value.lower()
        if not _EMAIL_RE.fullmatch(value):
            raise InvalidEntity(f"bad email: {value!r}")
        local, _, dom = value.partition("@")
        return f"{local}@{_norm_domain(dom)}"
    if type_ == "username":
        value = value.lstrip("@")
        if not _USERNAME_RE.fullmatch(value):
            raise InvalidEntity(f"bad username: {value!r}")
        return value.lower()
    if type_ == "phone":
        digits = re.sub(r"[^\d+]", "", value)
        if not re.fullmatch(r"\+?\d{5,17}", digits):
            raise InvalidEntity(f"bad phone: {value!r}")
        return digits
    if type_ == "hash":
        value = value.lower()
        if not re.fullmatch(r"[0-9a-f]{8,128}", value):
            raise InvalidEntity(f"bad hash: {value!r}")
        return value
    if type_ == "geo":
        m = re.fullmatch(r"\s*(-?\d{1,2}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)\s*", value)
        if not m:
            raise InvalidEntity(f"bad geo (expected 'lat,lon'): {value!r}")
        lat, lon = float(m.group(1)), float(m.group(2))
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise InvalidEntity("geo out of range")
        return f"{lat:.6f},{lon:.6f}"
    if type_ == "aircraft":
        return _norm_aircraft(value)
    if type_ == "vessel":
        return _norm_vessel(value)
    # free-form types: collapse whitespace, keep case
    return re.sub(r"\s+", " ", value)


def entity_id(type_: str, value: str) -> str:
    """Deterministic id: '<type>:<normalized value>' (or a hash for very long values)."""
    norm = normalize(type_, value)
    if len(norm) > 200:
        norm = "sha256-" + hashlib.sha256(norm.encode()).hexdigest()
    return f"{type_}:{norm}"


@dataclass(slots=True)
class Entity:
    type: str
    value: str
    attrs: dict[str, Any] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)   # module names that produced it
    tags: list[str] = field(default_factory=list)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    trust: Literal["untrusted", "analyst"] = "untrusted"

    def __post_init__(self) -> None:
        self.value = normalize(self.type, self.value)

    @property
    def id(self) -> str:
        return entity_id(self.type, self.value)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "type": self.type, "value": self.value, "attrs": self.attrs,
                "sources": self.sources, "tags": self.tags, "first_seen": self.first_seen,
                "last_seen": self.last_seen, "trust": self.trust}


@dataclass(slots=True)
class Relation:
    src: str            # entity id
    dst: str            # entity id
    kind: str
    source: str = ""    # module name
    attrs: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        if self.kind not in RELATION_KINDS:
            raise InvalidEntity(f"unknown relation kind {self.kind!r}")

    @property
    def id(self) -> str:
        return hashlib.sha256(f"{self.src}|{self.kind}|{self.dst}".encode()).hexdigest()[:24]

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "src": self.src, "dst": self.dst, "kind": self.kind,
                "source": self.source, "attrs": self.attrs, "ts": self.ts}


@dataclass(slots=True)
class Evidence:
    """A raw artefact stored content-addressed under <case>/evidence/. Immutable once written."""
    sha256: str
    module: str
    url: str = ""
    content_type: str = "application/octet-stream"
    size: int = 0
    retrieved_at: float = field(default_factory=time.time)
    entity_ids: list[str] = field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"sha256": self.sha256, "module": self.module, "url": self.url,
                "content_type": self.content_type, "size": self.size,
                "retrieved_at": self.retrieved_at, "entity_ids": self.entity_ids, "note": self.note}


@dataclass(slots=True)
class LogEvent:
    level: Literal["debug", "info", "warning", "error"]
    message: str
    code: str = ""          # stable name of what it says, for translation (docs/contracts/module-api.md)
    about: tuple[str, ...] = ()     # incomplete: attributes ("dns.txt"), kinds of relations; () = all


Finding = Union[Entity, Relation, Evidence, LogEvent]
