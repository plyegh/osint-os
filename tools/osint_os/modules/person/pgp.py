"""person.pgp — OpenPGP key published for an e-mail on keys.openpgp.org (passive).

``GET https://keys.openpgp.org/vks/v1/by-email/<email>`` returns an ASCII-armoured key only if
the address was verified by its owner (keys.openpgp.org strips unverified user IDs). The key is
parsed by a small, bounds-checked OpenPGP packet reader (RFC 4880 / RFC 9580): primary key
fingerprint (v4 SHA-1, v6 SHA-256), creation time, algorithm and user IDs. No crypto is
performed; nothing is imported into a keyring.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import quote

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import clip, fetch, first, mk, rel
from ._common import info as note

API = "https://keys.openpgp.org/vks/v1/by-email/"
ALGOS = {
    1: "RSA",
    2: "RSA",
    3: "RSA",
    16: "Elgamal",
    17: "DSA",
    18: "ECDH",
    19: "ECDSA",
    22: "EdDSA",
    25: "X25519",
    26: "X448",
    27: "Ed25519",
    28: "Ed448",
}
MAX_PACKETS = 500


class PgpParseError(ValueError):
    pass


@dataclass
class PgpKey:
    fingerprint: str = ""
    version: int = 0
    created: str = ""
    algorithm: str = ""
    uids: list[str] = field(default_factory=list)
    subkeys: int = 0


def dearmor(text: str) -> bytes:
    lines = text.replace("\r", "").split("\n")
    try:
        start = next(i for i, ln in enumerate(lines) if ln.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----"))
    except StopIteration as e:
        raise PgpParseError("no armoured public key block") from e
    i = start + 1
    while i < len(lines) and lines[i].strip():  # armour headers until blank line
        if ":" not in lines[i]:
            break
        i += 1
    b64: list[str] = []
    for ln in lines[i:]:
        ln = ln.strip()
        if ln.startswith("-----END") or (ln.startswith("=") and len(ln) == 5):
            break
        b64.append(ln)
    try:
        return base64.b64decode("".join(b64), validate=True)
    except (binascii.Error, ValueError) as e:
        raise PgpParseError("bad base64 in armour") from e


def _packets(data: bytes):
    i, n, count = 0, len(data), 0
    while i < n:
        count += 1
        if count > MAX_PACKETS:
            first(data, 0)          # says that something is left out
            return
        b = data[i]
        if not b & 0x80:
            raise PgpParseError("invalid packet header")
        if b & 0x40:  # new format
            tag = b & 0x3F
            if i + 1 >= n:
                raise PgpParseError("truncated header")
            o1 = data[i + 1]
            if o1 < 192:
                ln, hl = o1, 2
            elif o1 < 224:
                if i + 2 >= n:
                    raise PgpParseError("truncated header")
                ln, hl = ((o1 - 192) << 8) + data[i + 2] + 192, 3
            elif o1 == 255:
                if i + 5 >= n:
                    raise PgpParseError("truncated header")
                ln, hl = int.from_bytes(data[i + 2 : i + 6], "big"), 6
            else:
                raise PgpParseError("partial lengths not allowed in key packets")
        else:  # old format
            tag, lt = (b >> 2) & 0x0F, b & 0x03
            if lt == 3:
                raise PgpParseError("indeterminate length")
            size = (1, 2, 4)[lt]
            if i + size >= n:
                raise PgpParseError("truncated header")
            ln, hl = int.from_bytes(data[i + 1 : i + 1 + size], "big"), 1 + size
        body = data[i + hl : i + hl + ln]
        if len(body) != ln:
            raise PgpParseError("truncated packet")
        yield tag, body
        i += hl + ln


def parse_key(data: bytes) -> PgpKey:
    key = PgpKey()
    for tag, body in _packets(data):
        if tag == 6 and not key.fingerprint:
            if len(body) < 6:
                raise PgpParseError("short key packet")
            key.version = body[0]
            if key.version == 4:
                key.fingerprint = hashlib.sha1(
                    b"\x99" + len(body).to_bytes(2, "big") + body, usedforsecurity=False
                ).hexdigest()
            elif key.version == 6:
                key.fingerprint = hashlib.sha256(b"\x9b" + len(body).to_bytes(4, "big") + body).hexdigest()
            else:
                raise PgpParseError(f"unsupported key version {key.version}")
            ts = int.from_bytes(body[1:5], "big")
            key.created = datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            key.algorithm = ALGOS.get(body[5], f"algo-{body[5]}")
        elif tag == 13:
            key.uids.append(clip(body.decode("utf-8", errors="replace"), 300))
        elif tag == 14:
            key.subkeys += 1
    if not key.fingerprint:
        raise PgpParseError("no primary key packet")
    key.uids = first(key.uids, 50)
    return key


def _uid_email(uid: str) -> str | None:
    if "<" in uid and uid.endswith(">"):
        return uid[uid.rindex("<") + 1 : -1]
    return uid if "@" in uid and " " not in uid else None


class OpenPgpKey(Module):
    name = "person.pgp"
    title = "OpenPGP key (keys.openpgp.org)"
    title_ko = "OpenPGP 키 (keys.openpgp.org)"
    description = ("Verified OpenPGP key for an e-mail on keys.openpgp.org (it gets the address): "
                   "fingerprint, created, user IDs.")
    description_ko = ("keys.openpgp.org에 주소를 보내 이메일로 확인된 OpenPGP 키의 지문, 생성일, 사용자 ID를 "
                      "조회합니다.")
    category = "person"
    input_types = frozenset({"email"})
    output_types = frozenset({"hash", "email", "url"})
    level = "passive"
    hosts = ("keys.openpgp.org",)
    rate_per_host = 1.0
    timeout = 30.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        f = await fetch(
            ctx, API + quote(entity.value, safe="@"), what="keys.openpgp.org", max_bytes=1_000_000
        )
        if f is None:
            yield note("keys.openpgp.org: no key that was verified for this address", "no_result")
            return
        yield f.evidence
        ev = f.evidence.sha256
        if f.resp.truncated:
            raise ModuleError("keys.openpgp.org: key too large")
        try:
            key = parse_key(dearmor(f.resp.content.decode("ascii", errors="replace")))
        except PgpParseError as e:
            raise ModuleError(f"keys.openpgp.org: could not parse key ({e})") from e
        fpr = key.fingerprint.upper()
        info = {
            "fingerprint": fpr,
            "key_version": key.version,
            "created": key.created,
            "algorithm": key.algorithm,
            "uids": key.uids,
            "subkeys": key.subkeys,
            "key_url": f"https://keys.openpgp.org/vks/v1/by-fingerprint/{fpr}",
        }
        yield mk("email", entity.value, n, evidence=ev, pgp=info) or entity
        h = mk(
            "hash",
            key.fingerprint,
            n,
            evidence=ev,
            algorithm="sha1" if key.version == 4 else "sha256",
            kind="pgp_fingerprint",
            created=key.created,
            uids=key.uids,
        )
        if h is None:
            return
        yield h
        yield rel(entity, h, "mentions", n, via="openpgp-key")
        for uid in key.uids:
            other = mk("email", _uid_email(uid), n, evidence=ev, pgp_uid=uid)
            if other and other.id != entity.id:
                yield other
                yield rel(h, other, "mentions", n, via="openpgp-uid")
