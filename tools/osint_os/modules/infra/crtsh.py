"""infra.crtsh — Certificate Transparency search via crt.sh (passive).

``GET https://crt.sh/?q=%.<domain>&output=json`` returns a JSON array of log entries.
Popular domains produce very large answers; when the body hits ``max_bytes`` we salvage the
complete objects at the start of the (truncated) array instead of failing.

An entry lists only the names below the domain that was asked, and the common name, which can be another
site. So other sites on a certificate can show up here, but their number is not known: ``infra.certspotter``
and ``infra.crtsh_cert`` see all names.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._busy import fetch
from ._certs import others, sites, told
from ._common import first, info, is_subdomain, mk, opt_int, rel, s, warn

URL = "https://crt.sh/"


def salvage_array(content: bytes, max_items: int) -> tuple[list[Any], bool]:
    """Decode objects from a (possibly truncated) JSON array one by one.

    Returns (items, complete). Never raises on malformed input."""
    text = content.decode("utf-8", errors="replace")
    i = text.find("[")
    if i < 0:
        return [], False
    dec = json.JSONDecoder()
    items: list[Any] = []
    i += 1
    n = len(text)
    while len(items) < max_items:
        while i < n and text[i] in " \t\r\n,":
            i += 1
        if i >= n:
            return items, False
        if text[i] == "]":
            return items, True
        try:
            obj, i = dec.raw_decode(text, i)
        except (ValueError, RecursionError):
            return items, False
        items.append(obj)
    return items, False


class CrtSh(Module):
    name = "infra.crtsh"
    title = "crt.sh certificate transparency"
    title_ko = "crt.sh 인증서 투명성 로그"
    description = "Sub-domains and certificates for a domain from crt.sh CT log search."
    description_ko = "crt.sh의 인증서 투명성(CT) 로그에서 도메인의 하위 도메인과 인증서를 찾아요."
    category = "infra"
    input_types = frozenset({"domain"})
    output_types = frozenset({"domain", "certificate"})
    level = "passive"
    hosts = ("crt.sh",)
    rate_per_host = 0.5
    timeout = 180.0
    catalog_refs = ()
    volatile_attrs = ("ct_certificates",)
    history = True
    probe = ("domain", "iana.org")  # has had public certificates for its web site for many years

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        dom = entity.value
        max_bytes = opt_int(ctx, n, "max_bytes", 25_000_000, 100_000, 100_000_000)
        max_certs = opt_int(ctx, n, "max_certificates", 500, 0, 5000)
        max_subs = opt_int(ctx, n, "max_subdomains", 5000, 1, 50000)
        params = {"q": f"%.{dom}", "output": "json", "deduplicate": "Y"}
        f = await fetch(ctx, URL, what="crt.sh", params=params, max_bytes=max_bytes, timeout=120.0)
        if f is None:       # only for a source that may answer 404
            raise ModuleError("crt.sh: no answer")
        yield f.evidence
        ev = f.evidence.sha256
        items, complete = salvage_array(f.resp.content, 200_000)
        if f.resp.truncated or not complete:
            if not items and not f.resp.truncated:
                raise ModuleError("crt.sh: response is not a JSON array; the source may be busy, "
                                  "try again later")
            yield warn(f"crt.sh: response too large or malformed; using the first {len(items)} entries",
                       "partial")
        elif not items:
            yield info("crt.sh: no certificate in the logs for this domain", "no_result")

        subs: dict[str, set[str]] = {}  # name -> cert ids
        certs: dict[str, dict[str, Any]] = {}
        left_out: set[str] = set()
        on: dict[str, set[str]] = {}
        for it in items:
            if not isinstance(it, dict):
                continue
            cid = it.get("id")
            if isinstance(cid, bool) or not isinstance(cid, (int, str)) or not str(cid).isdigit():
                continue
            cid = str(cid)
            names: set[str] = set()
            strange: set[str] = set()
            raw = " ".join(x for x in (it.get("name_value"), it.get("common_name")) if isinstance(x, str))
            for token in first(raw.split(), 1000):
                if "@" in token:
                    continue
                wildcard = token.startswith("*.")
                d = mk("domain", token, n)
                if d is None:
                    continue
                if not is_subdomain(d.value, dom):
                    strange.add(token.lower())
                    continue
                names.add(token.lower())
                if len(subs) < max_subs or d.value in subs:
                    subs.setdefault(d.value, set()).add(cid)
                else:
                    left_out.add(d.value)
                if wildcard and d.value in subs:
                    subs.setdefault(d.value, set()).add("wildcard")
            if names and strange:
                on[cid] = sites(strange, n)
            if names and cid not in certs:
                certs[cid] = {
                    "issuer": s(it.get("issuer_name"), 300),
                    "not_before": s(it.get("not_before"), 40),
                    "not_after": s(it.get("not_after"), 40),
                    "serial": s(it.get("serial_number"), 100),
                    "logged_at": s(it.get("entry_timestamp"), 40),
                    "names": first(sorted(names | strange), 100),
                }

        if left_out:
            yield warn(f"crt.sh: {len(left_out)} more names not shown (setting modules.{n}.max_subdomains)",
                       "partial")
        for sub in sorted(subs):
            wildcard = "wildcard" in subs[sub]
            d = mk(
                "domain",
                sub,
                n,
                evidence=ev,
                ct_certificates=len(subs[sub] - {"wildcard"}),
                wildcard_cert=True if wildcard else None,
            )
            if d is None:
                continue
            yield d
            if d.value != dom:
                yield rel(d, entity, "subdomain_of", n)

        newest = sorted(certs.items(), key=lambda kv: (kv[1]["not_before"] or "", kv[0]), reverse=True)
        for cid, c in newest[:max_certs]:
            ce = mk("certificate", f"crt.sh:{cid}", n, evidence=ev, url=f"https://crt.sh/?id={cid}", **c)
            if ce is None:
                continue
            yield ce
            tied: set[str] = set()
            for name in c["names"]:
                d = mk("domain", name, n)
                if d and d.value in subs and d.id not in tied:
                    tied.add(d.id)
                    yield rel(ce, d, "issued_for", n)
        if len(certs) > max_certs:
            yield warn(f"crt.sh: {len(certs)} certificates found, emitted the {max_certs} newest", "partial")
        if found := others(on, dom):
            if me := mk("domain", dom, n, evidence=ev, crtsh={"other_sites": found["other_sites"]}):
                yield me
            yield told("crt.sh", found, ". This list is not complete: infra.crtsh_cert reads all names of a "
                       "certificate")
