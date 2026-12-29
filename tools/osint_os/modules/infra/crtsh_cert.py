"""infra.crtsh_cert — details of one certificate from crt.sh by SHA-256 fingerprint (passive).

``GET https://crt.sh/?d=<sha256-hex | crt.sh id>`` downloads the certificate as PEM (the
"Download Certificate: PEM" link on every crt.sh certificate page). We parse it locally with a
bounded DER reader (``_x509``) and, when the input was a fingerprint, **verify** that the SHA-256
of the returned DER equals it, so a wrong/garbled answer can never be attributed to the input.

Accepted ``certificate`` values: ``sha256:<64 hex>`` (infra.certspotter), a bare 64-hex
fingerprint (colons/spaces allowed, as copied from browsers/openssl) and ``crt.sh:<id>``
(infra.crtsh). Anything else is skipped with an info message.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._busy import fetch
from ._certs import on_certificate
from ._common import clip, first, info, mk, rel
from ._x509 import CertParseError, parse_cert
from .crtsh import URL

_HEX64 = re.compile(r"[0-9a-f]{64}")
_CRTSH_ID = re.compile(r"crt\.sh:(\d{1,20})")
MAX_NAMES = 500


def parse_identifier(value: str) -> tuple[str, str] | None:
    """('sha256', hex) | ('id', digits) | None."""
    v = value.strip().lower()
    m = _CRTSH_ID.fullmatch(v)
    if m:
        return "id", m.group(1)
    if v.startswith("sha256:"):
        v = v[7:]
    v = re.sub(r"[\s:]", "", v)
    if _HEX64.fullmatch(v):
        return "sha256", v
    return None


class CrtShCertificate(Module):
    name = "infra.crtsh_cert"
    title = "crt.sh certificate details"
    title_ko = "crt.sh 인증서 상세"
    description = (
        "Issuer, subject, validity and SAN names of a certificate (SHA-256 fingerprint or crt.sh id) "
        "downloaded from crt.sh and parsed locally."
    )
    description_ko = (
        "SHA-256 지문이나 crt.sh 번호로 인증서를 받아 발급자, 주체, 유효 기간, SAN 이름을 읽어요."
    )
    category = "infra"
    input_types = frozenset({"certificate"})
    output_types = frozenset({"certificate", "domain", "ip", "email", "organization"})
    level = "passive"
    hosts = ("crt.sh",)
    rate_per_host = 0.5
    timeout = 90.0
    catalog_refs = ()
    # ISRG Root X1, the root of Let's Encrypt (letsencrypt.org/certificates)
    probe = ("certificate", "sha256:96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6")

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        ident = parse_identifier(entity.value)
        if ident is None:
            yield info(f"{n}: not a SHA-256 fingerprint or crt.sh id, nothing asked", "not_a_name_there")
            return
        kind, key = ident
        f = await fetch(
            ctx, URL, what="crt.sh certificate", params={"d": key}, max_bytes=200_000, timeout=60.0,
            not_found_ok=True,
        )
        if f is None:
            yield info(f"crt.sh: certificate {key[:20]} not found", "no_result")
            return
        yield f.evidence
        ev = f.evidence.sha256
        if f.resp.truncated:
            raise ModuleError("crt.sh: certificate download exceeded the size limit")
        try:
            cert = parse_cert(f.resp.content)
        except CertParseError as e:
            raise ModuleError(f"crt.sh: response is not a parseable certificate ({clip(e, 100)})") from e
        if kind == "sha256" and cert.sha256 != key:
            raise ModuleError("crt.sh returned a certificate whose SHA-256 does not match the request")

        attrs = {
            "sha256": cert.sha256,
            "sha1": cert.sha1,
            "serial": cert.serial,
            "issuer": cert.dn("issuer") or None,
            "subject": cert.dn("subject") or None,
            "not_before": cert.not_before,
            "not_after": cert.not_after,
            "self_issued": cert.self_issued,
            "is_ca": cert.is_ca,
            **on_certificate(cert.dns_names, n),
            "url": f"https://crt.sh/?q={cert.sha256}",
        }
        main = mk("certificate", entity.value, n, evidence=ev, **attrs)
        if main is None:  # cannot happen for a value we parsed, but never trust that
            return
        yield main
        canon = mk("certificate", f"sha256:{cert.sha256}", n, evidence=ev, **attrs)
        if canon is not None and canon.id != main.id:
            yield canon
            yield rel(main, canon, "same_as", n, via="sha256")

        seen: set[str] = set()
        names = list(cert.dns_names) + list(cert.subject.get("CN", []))
        for raw in first(names, MAX_NAMES * 2):
            if len(seen) >= MAX_NAMES:
                yield info(f"crt.sh: certificate lists more than {MAX_NAMES} names; rest ignored", "partial")
                break
            wildcard = raw.startswith("*.")
            d = mk("domain", raw, n, evidence=ev, wildcard_cert=True if wildcard else None)
            if d is None or d.id in seen:
                continue
            seen.add(d.id)
            yield d
            yield rel(main, d, "issued_for", n, wildcard=wildcard or None)
        for raw in first(cert.ip_addresses, 100):
            ip = mk("ip", raw, n, evidence=ev)
            if ip:
                yield ip
                yield rel(main, ip, "mentions", n, field="san_ip")
        for raw in first(cert.emails, 100):
            em = mk("email", raw, n, evidence=ev)
            if em:
                yield em
                yield rel(main, em, "mentions", n, field="san_email")
        for org_name in first(cert.subject.get("O", []), 3):
            org = mk("organization", org_name, n, evidence=ev, country=(cert.subject.get("C") or [None])[0])
            if org:
                yield org
                yield rel(main, org, "mentions", n, field="subject_o")
