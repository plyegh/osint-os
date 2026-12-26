"""infra.rdap — registration data (RDAP, RFC 9083) for domains, IPs, netblocks and ASNs (passive).

Requests go to the public bootstrap redirector ``https://rdap.org/<type>/<object>``, which
answers with an HTTP redirect to the authoritative registry/RIR RDAP server (from the IANA
bootstrap registry). The runtime re-checks the egress policy on every redirect, so every
registry host we may be redirected to must be declared in ``hosts``. The list below covers the
five RIRs and the largest gTLD/ccTLD registries; an object served by any other registry fails
with a clear "not in allowlist" error rather than silently contacting an undeclared host.
Extending coverage = adding a host here (reviewed by ⑩), never a wildcard.
"""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator, Iterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, EgressDenied, Module, ModuleError
from ._common import as_dict, as_list, clip, fetch_json, first, mk, not_sent, public_net, rel, s

BOOTSTRAP = "https://rdap.org"
RIR_HOSTS = ("rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net", "rdap.afrinic.net")
REGISTRY_HOSTS = (
    "rdap.verisign.com",  # .com .net
    "rdap.publicinterestregistry.org",  # .org
    "rdap.identitydigital.services",  # .info .io .ai and ~300 Identity Digital gTLDs
    "pubapi.registry.google",  # .dev .app .page ...
    "rdap.centralnic.com",  # .xyz .online .site ...
    "rdap.nominet.uk",  # .uk
    "rdap.nic.fr",  # .fr
    "rdap.sidn.nl",  # .nl
    "rdap.registro.br",  # .br
    "rdap.nic.cz",  # .cz
)
REDACTED_HINTS = (
    "redacted",
    "privacy",
    "not disclosed",
    "withheld",
    "data protected",
    "gdpr",
    "statutory masking",
    "non-public",
)
MAX_ENTITIES = 50
NAMED_ROLES = frozenset({"registrar", "registrant", "sponsor"})  # contact roles keep only e-mails


def _vcard(ent: dict[str, Any]) -> dict[str, Any]:
    """Extract fn/org/kind/emails/country from an RDAP jCard (RFC 7095)."""
    out: dict[str, Any] = {"emails": []}
    arr = as_list(ent.get("vcardArray"), 2)
    if len(arr) != 2 or arr[0] != "vcard":
        return out
    for prop in as_list(arr[1], 100):
        if not isinstance(prop, list) or len(prop) < 4 or not isinstance(prop[0], str):
            continue
        key, params, val = prop[0].lower(), as_dict(prop[1]), prop[3]
        if isinstance(val, list):
            val = " ".join(str(v) for v in val if isinstance(v, (str, int)) and v)
        if key in ("fn", "org", "kind") and isinstance(val, str):
            out[key] = clip(val, 300).strip()
        elif key == "email" and isinstance(val, str):
            out["emails"].append(val.strip())
        elif key == "adr":
            label = params.get("label")
            if isinstance(label, str):
                out["address"] = clip(label, 500)
            cc = params.get("cc")
            if isinstance(cc, str):
                out["country"] = clip(cc, 10)
    return out


def _walk(entities: Any, depth: int = 0) -> Iterator[dict[str, Any]]:
    """Flatten nested RDAP entities (e.g. registrar -> abuse contact), bounded."""
    if depth > 3:
        as_list(entities, 0)        # says that something is left out
        return
    for e in as_list(entities, MAX_ENTITIES):
        if isinstance(e, dict):
            yield e
            yield from _walk(e.get("entities"), depth + 1)


def _redacted(v: str | None) -> bool:
    return not v or any(h in v.lower() for h in REDACTED_HINTS)


def _events(obj: dict[str, Any]) -> dict[str, str]:
    out = {}
    for ev in as_list(obj.get("events"), 50):
        ev = as_dict(ev)
        act, date = s(ev.get("eventAction"), 60), s(ev.get("eventDate"), 40)
        if act and date:
            out[act] = date
    return out


class Rdap(Module):
    name = "infra.rdap"
    title = "RDAP registration data"
    title_ko = "RDAP 등록 정보"
    description = (
        "Registrar, registrant organisation, abuse contacts, dates and status for a domain, "
        "IP, netblock or ASN via RDAP (rdap.org bootstrap redirector)."
    )
    description_ko = (
        "도메인, IP, IP 대역, ASN의 등록기관, 등록자, 신고 연락처, 날짜, 상태를 RDAP(rdap.org)로 "
        "조회합니다."
    )
    category = "infra"
    input_types = frozenset({"domain", "ip", "netblock", "asn"})
    output_types = frozenset({"organization", "email", "netblock", "domain", "asn"})
    level = "passive"
    hosts = ("rdap.org", *RIR_HOSTS, *REGISTRY_HOSTS)
    rate_per_host = 1.0
    timeout = 60.0
    catalog_refs = ()
    volatile_attrs = ("rdap.events.last update of RDAP database",)
    probe = ("domain", "example.com")  # reserved by RFC 2606 and registered for good, with name servers

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        if entity.type == "domain":
            path = f"domain/{entity.value}"
        elif entity.type in ("ip", "netblock"):
            if public_net(entity.value) is None:
                yield not_sent("rdap")
                return
            path = f"ip/{entity.value}"
        else:
            path = f"autnum/{entity.value[2:]}"
        try:
            f = await fetch_json(
                ctx,
                f"{BOOTSTRAP}/{path}",
                what="rdap",
                max_bytes=2_000_000,
                headers={"Accept": "application/rdap+json, application/json"},
            )
        except EgressDenied as e:
            raise ModuleError(
                "rdap: the authoritative RDAP server for this object is not in the "
                f"module's host allowlist ({e})", code="blocked"
            ) from e
        if f is None:
            return
        yield f.evidence
        ev = f.evidence.sha256
        obj = as_dict(f.data)
        if not obj:
            raise ModuleError("rdap: unexpected response shape")
        if s(obj.get("errorCode"), 10):
            raise ModuleError(f"rdap: server error {s(obj.get('errorCode'), 10)}: {s(obj.get('title'), 200)}")
        info: dict[str, Any] = {
            "server": clip(f.resp.url, 300),
            "handle": s(obj.get("handle"), 100),
            "status": [x for x in (s(v, 60) for v in as_list(obj.get("status"), 20)) if x],
            "events": _events(obj),
        }

        subject = entity
        if entity.type == "ip" or entity.type == "netblock":
            nets = []
            for c in as_list(obj.get("cidr0_cidrs"), 10):
                c = as_dict(c)
                pfx = s(c.get("v4prefix"), 50) or s(c.get("v6prefix"), 50)
                ln = c.get("length")
                if pfx and isinstance(ln, int) and not isinstance(ln, bool):
                    nets.append(f"{pfx}/{ln}")
            if not nets:
                start, end = s(obj.get("startAddress"), 50), s(obj.get("endAddress"), 50)
                if start and end:
                    nets.extend(_range_to_cidrs(start, end))
            for net in first(nets, 10):
                nb = mk(
                    "netblock",
                    net,
                    n,
                    evidence=ev,
                    name=s(obj.get("name"), 200),
                    country=s(obj.get("country"), 10),
                    rdap_handle=info["handle"],
                    type=s(obj.get("type"), 60),
                )
                if nb is None or nb.id == entity.id:
                    continue
                yield nb
                yield rel(entity, nb, "belongs_to", n)
                subject = nb
            info["name"] = s(obj.get("name"), 200)
            info["country"] = s(obj.get("country"), 10)
        elif entity.type == "asn":
            info["name"] = s(obj.get("name"), 200)
            info["country"] = s(obj.get("country"), 10)
        else:
            ds = as_dict(obj.get("secureDNS")).get("delegationSigned")
            info["dnssec"] = ds if isinstance(ds, bool) else None
            for ns in as_list(obj.get("nameservers"), 20):
                d = mk("domain", as_dict(ns).get("ldhName"), n)
                if d:
                    yield d
                    yield rel(entity, d, "name_server", n, via="rdap")

        seen: set[tuple[str, str]] = set()
        for ent in _walk(obj.get("entities")):
            roles = [r for r in (s(x, 40) for x in as_list(ent.get("roles"), 10)) if r]
            vc = _vcard(ent)
            role = ",".join(roles) or "contact"
            if "registrar" in roles:
                for pid in as_list(ent.get("publicIds"), 5):
                    pid = as_dict(pid)
                    if "iana" in str(pid.get("type", "")).lower():
                        info["registrar_iana_id"] = s(pid.get("identifier"), 20)
                info["registrar"] = vc.get("fn") or vc.get("org")
            nm = vc.get("org") or vc.get("fn")
            if nm and not _redacted(nm) and NAMED_ROLES.intersection(roles):
                if vc.get("kind") == "individual" and "registrar" not in roles:
                    org = mk("person", nm, n, evidence=ev, role=role)
                else:
                    org = mk("organization", nm, n, evidence=ev, role=role, country=vc.get("country"))
                if org and (org.id, role) not in seen:
                    seen.add((org.id, role))
                    yield org
                    yield rel(subject, org, "registered_by", n, role=role)
            for addr in first(vc["emails"], 5):
                em = mk("email", addr, n, evidence=ev, role=role)
                if em and not _redacted(em.value) and (em.id, role) not in seen:
                    seen.add((em.id, role))
                    yield em
                    yield rel(subject, em, "registered_by", n, role=role)

        upd = mk(
            subject.type,
            subject.value,
            n,
            evidence=ev,
            rdap={k: v for k, v in info.items() if v not in (None, "", [], {})},
        )
        if upd:
            yield upd


def _range_to_cidrs(start: str, end: str) -> list[str]:
    try:
        a, b = ipaddress.ip_address(start), ipaddress.ip_address(end)
        if a.version != b.version or a > b:
            return []
        return [str(c) for c in ipaddress.summarize_address_range(a, b)]  # type: ignore[arg-type]
    except ValueError:
        return []
