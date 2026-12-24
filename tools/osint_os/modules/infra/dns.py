"""infra.dns — passive DNS record collection through the runtime resolver (ctx.dns).

Queries A/AAAA/MX/NS/TXT/SOA/CAA plus ``_dmarc.<domain>`` TXT, parses SPF and DMARC and
recognises a few well-known verification tokens / mail providers as technologies. A lookup that got no
answer is listed in ``lookups_failed`` and never stored as "absent"; if all failed, the run is an error.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module
from ._common import (
    MAX_TXT,
    Lookups,
    clip,
    find_dmarc,
    info,
    mailto_addrs,
    mk,
    parse_spf,
    rel,
    txt_join,
    warn,
)

MAX_PER_TYPE = 50
# what each lookup gives: it is unknown when there was no answer, and the rest can still be compared
GIVES: dict[str, tuple[str, ...]] = {
    "A": ("resolves_to",), "AAAA": ("resolves_to",), "NS": ("name_server",),
    "MX": ("mail_handled_by", "uses_technology", "dns.null_mx"),
    "SOA": ("has_email", "dns.soa"),
    "TXT": ("links_to", "uses_technology", "dns.txt", "dns.spf", "dns.spf_error"),
    "DMARC": ("has_email", "dns.dmarc"), "CAA": ("dns.caa",),
}

# TXT verification-token prefix -> technology/service name
TXT_TOKENS: dict[str, str] = {
    "google-site-verification=": "Google Search Console",
    "ms=": "Microsoft 365",
    "facebook-domain-verification=": "Meta Business",
    "apple-domain-verification=": "Apple",
    "atlassian-domain-verification=": "Atlassian",
    "docusign=": "DocuSign",
    "stripe-verification=": "Stripe",
    "globalsign-domain-verification=": "GlobalSign",
    "zoom-domain-verification": "Zoom",
    "slack-domain-verification=": "Slack",
    "adobe-idp-site-verification=": "Adobe",
    "hubspot-developer-verification=": "HubSpot",
    "openai-domain-verification=": "OpenAI",
    "_github-challenge": "GitHub",
    "cisco-ci-domain-verification=": "Cisco Webex",
    "dropbox-domain-verification=": "Dropbox",
}
# MX host suffix -> mail provider
MX_PROVIDERS: dict[str, str] = {
    "google.com": "Google Workspace",
    "googlemail.com": "Google Workspace",
    "mail.protection.outlook.com": "Microsoft 365",
    "pphosted.com": "Proofpoint",
    "mimecast.com": "Mimecast",
    "messagelabs.com": "Broadcom Email Security",
    "zoho.com": "Zoho Mail",
    "zoho.eu": "Zoho Mail",
    "protonmail.ch": "Proton Mail",
    "mailgun.org": "Mailgun",
    "sendgrid.net": "SendGrid",
    "amazonaws.com": "Amazon SES",
    "yandex.net": "Yandex 360",
    "icloud.com": "iCloud Mail",
    "barracudanetworks.com": "Barracuda",
}


def _last_dot_split(rname: str) -> str | None:
    """SOA RNAME 'host\\.master.example.com.' -> 'host.master@example.com'."""
    rname = rname.rstrip(".")
    i = 0
    while i < len(rname):
        if rname[i] == "\\":
            i += 2
            continue
        if rname[i] == ".":
            return rname[:i].replace("\\.", ".") + "@" + rname[i + 1 :]
        i += 1
    return None


class DnsRecords(Module):
    name = "infra.dns"
    title = "DNS records"
    title_ko = "DNS 레코드"
    description = (
        "A/AAAA/MX/NS/TXT/SOA/CAA records and _dmarc TXT via the system resolver; "
        "parses SPF/DMARC; flags known verification tokens and mail providers."
    )
    description_ko = (
        "시스템 DNS로 A, AAAA, MX, NS, TXT, SOA, CAA, _dmarc 레코드를 조회하고 SPF와 DMARC, 서비스 "
        "인증 토큰, 메일 서비스를 해석합니다."
    )
    category = "infra"
    input_types = frozenset({"domain"})
    output_types = frozenset({"ip", "domain", "email", "netblock", "technology"})
    level = "passive"
    hosts = ()
    timeout = 60.0
    resolves_target = True
    catalog_refs = ()
    volatile_attrs = ("dns.soa.serial", "dns.lookups_failed")
    rotating = frozenset({"ip"})

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        dom = entity.value
        attrs: dict[str, Any] = {}
        look = Lookups(ctx)

        for rdtype in ("A", "AAAA"):
            for rd in await look(dom, rdtype, MAX_PER_TYPE, GIVES[rdtype]) or []:
                ip = mk("ip", rd, n, version=4 if rdtype == "A" else 6)
                if ip:
                    yield ip
                    yield rel(entity, ip, "resolves_to", n, rdtype=rdtype)

        mx_hosts: list[str] = []
        for rd in await look(dom, "MX", MAX_PER_TYPE, GIVES["MX"]) or []:
            parts = rd.split()
            if len(parts) != 2 or not parts[0].isdigit():
                continue
            if parts[1] == ".":
                attrs["null_mx"] = True  # RFC 7505: domain accepts no mail
                continue
            mx = mk("domain", parts[1], n)
            if mx:
                mx_hosts.append(mx.value)
                yield mx
                yield rel(entity, mx, "mail_handled_by", n, preference=int(parts[0]))
        techs: dict[str, str] = {}
        for h in mx_hosts:
            for suffix, prov in MX_PROVIDERS.items():
                if h == suffix or h.endswith("." + suffix):
                    techs[prov] = f"mx:{h}"

        for rd in await look(dom, "NS", MAX_PER_TYPE, GIVES["NS"]) or []:
            ns = mk("domain", rd.split()[0] if rd.split() else "", n)
            if ns:
                yield ns
                yield rel(entity, ns, "name_server", n)

        soa = await look(dom, "SOA", about=GIVES["SOA"])
        if soa:
            p = soa[0].split()
            if len(p) >= 7:
                attrs["soa"] = {"mname": clip(p[0], 255), "rname": clip(p[1], 255), "serial": clip(p[2], 20)}
                addr = _last_dot_split(p[1])
                email = mk("email", addr, n, role="soa-rname") if addr else None
                if email:
                    yield email
                    yield rel(entity, email, "has_email", n, via="soa")

        txts = [txt_join(t) for t in await look(dom, "TXT", MAX_TXT, GIVES["TXT"]) or []]
        if txts:
            attrs["txt"] = txts
        spf_records = [sp for sp in (parse_spf(t) for t in txts) if sp]
        if len(spf_records) > 1:
            attrs["spf_error"] = "multiple SPF records (permerror)"
        if spf_records:
            spf = spf_records[0]
            attrs["spf"] = spf
            for inc in spf["include"] + ([spf["redirect"]] if spf["redirect"] else []):
                d = mk("domain", inc, n)
                if d:
                    yield d
                    yield rel(entity, d, "links_to", n, via="spf")
            for net in spf["ip4"] + spf["ip6"]:
                nb = mk("netblock", net, n)
                if nb:
                    yield nb
                    yield rel(entity, nb, "links_to", n, via="spf")
        for t in txts:
            low = t.lower()
            for prefix, tech in TXT_TOKENS.items():
                if low.startswith(prefix):
                    techs.setdefault(tech, "txt")

        own = look.records
        dmarc, dmarc_at = await find_dmarc(look, dom, GIVES["DMARC"])
        if dmarc:
            attrs["dmarc"] = dmarc if dmarc_at == dom else {**dmarc, "inherited_from": dmarc_at}
            for addr in mailto_addrs(list(dmarc.get("rua", [])) + list(dmarc.get("ruf", []))):
                e = mk("email", addr, n, role="dmarc-report")
                if e:
                    yield e
                    yield rel(entity, e, "has_email", n, via="dmarc")

        caa = [clip(c, 300) for c in await look(dom, "CAA", MAX_PER_TYPE, GIVES["CAA"]) or []]
        if caa:
            attrs["caa"] = caa
        if dmarc_at and not dmarc and (own or caa):
            attrs["dmarc"] = {"present": False}     # a resolver that knows nothing of the name says nothing
                                                    # about its policy

        look.check()
        if look.failed:
            attrs["lookups_failed"] = look.failed
            yield warn(f"no answer for {', '.join(look.failed)}: the records may still exist", "partial",
                       look.unknown())
        elif not (own or caa or dmarc):
            yield info("dns: no record of any kind", "no_result")

        for tech, via in sorted(techs.items()):
            t = mk("technology", tech, n, kind="service")
            if t:
                yield t
                yield rel(entity, t, "uses_technology", n, via=via)

        upd = mk("domain", dom, n, dns=attrs)
        if upd:
            yield upd
