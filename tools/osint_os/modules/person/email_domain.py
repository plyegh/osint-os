"""person.email_domain — mail posture of an e-mail address's domain (passive, DNS only).

MX (incl. RFC 7505 null MX), SPF and DMARC of the domain via ctx.dns, plus offline heuristics
from small bundled lists: disposable-address providers and large free-mail providers. Nothing
is sent to the mail server (no SMTP RCPT probing — that would be active and is unreliable).
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module
from ._common import mk, parse_dmarc, parse_spf, rel, txt_join

# Small curated sample of well-known disposable/throw-away mail domains (heuristic only).
DISPOSABLE = frozenset(
    {
        "10minutemail.com",
        "10minutemail.net",
        "20minutemail.com",
        "33mail.com",
        "anonaddy.me",
        "burnermail.io",
        "discard.email",
        "dispostable.com",
        "dropmail.me",
        "emailondeck.com",
        "fakeinbox.com",
        "getairmail.com",
        "getnada.com",
        "guerrillamail.biz",
        "guerrillamail.com",
        "guerrillamail.de",
        "guerrillamail.info",
        "guerrillamail.net",
        "guerrillamail.org",
        "guerrillamailblock.com",
        "harakirimail.com",
        "inboxbear.com",
        "incognitomail.org",
        "jetable.org",
        "mail.tm",
        "mail-temp.com",
        "mailcatch.com",
        "maildrop.cc",
        "mailinator.com",
        "mailinator.net",
        "mailinator2.com",
        "mailnesia.com",
        "mailpoof.com",
        "mintemail.com",
        "moakt.com",
        "mohmal.com",
        "mytemp.email",
        "nada.email",
        "sharklasers.com",
        "spam4.me",
        "spambox.us",
        "spamgourmet.com",
        "tempail.com",
        "tempinbox.com",
        "tempmail.dev",
        "tempmail.net",
        "tempmail.plus",
        "tempmailo.com",
        "temp-mail.io",
        "temp-mail.org",
        "tempr.email",
        "throwawaymail.com",
        "trashmail.com",
        "trashmail.de",
        "trashmail.net",
        "yopmail.com",
        "yopmail.fr",
        "yopmail.net",
        "minuteinbox.com",
        "emailfake.com",
        "fakemail.net",
        "luxusmail.org",
        "tmail.ws",
        "tmpmail.org",
        "tmpmail.net",
        "1secmail.com",
        "1secmail.net",
        "1secmail.org",
        "byom.de",
        "trbvm.com",
        "grr.la",
        "pokemail.net",
    }
)
FREEMAIL = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "yahoo.com",
        "ymail.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "aol.com",
        "proton.me",
        "protonmail.com",
        "pm.me",
        "gmx.com",
        "gmx.de",
        "gmx.net",
        "web.de",
        "mail.com",
        "yandex.ru",
        "yandex.com",
        "mail.ru",
        "qq.com",
        "163.com",
        "126.com",
        "naver.com",
        "daum.net",
        "hanmail.net",
        "zoho.com",
        "tutanota.com",
        "tuta.io",
        "fastmail.com",
        "seznam.cz",
        "libero.it",
        "orange.fr",
        "free.fr",
    }
)


def _matches(dom: str, names: frozenset[str]) -> bool:
    parts = dom.split(".")
    return any(".".join(parts[i:]) in names for i in range(len(parts) - 1))


class EmailDomain(Module):
    name = "person.email_domain"
    title = "E-mail domain posture"
    description = "MX/SPF/DMARC of the address's domain; disposable and free-mail heuristics (offline lists)."
    category = "person"
    input_types = frozenset({"email"})
    output_types = frozenset({"domain"})
    level = "passive"
    hosts = ()
    timeout = 30.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        dom = entity.value.rsplit("@", 1)[1]
        d = mk("domain", dom, n)
        if d is None:
            return
        info: dict[str, object] = {
            "disposable": _matches(dom, DISPOSABLE),
            "freemail": _matches(dom, FREEMAIL),
        }
        mx_hosts = []
        null_mx = False
        for rd in (await ctx.dns.resolve(dom, "MX"))[:20]:
            p = rd.split()
            if len(p) != 2 or not p[0].isdigit():
                continue
            if p[1] == ".":
                null_mx = True
                continue
            mx = mk("domain", p[1], n)
            if mx:
                mx_hosts.append((int(p[0]), mx))
        info["mx"] = [m.value for _, m in sorted(mx_hosts, key=lambda x: x[0])]
        info["null_mx"] = null_mx
        if not mx_hosts and not null_mx:
            info["implicit_mx_a"] = bool(await ctx.dns.resolve(dom, "A"))
        info["accepts_mail"] = bool(mx_hosts) or bool(info.get("implicit_mx_a"))
        spf = next(
            (x for x in (parse_spf(txt_join(t)) for t in (await ctx.dns.resolve(dom, "TXT"))[:30]) if x), None
        )
        info["spf"] = {"present": spf is not None, "all": spf["all"] if spf else None}
        dmarc = next(
            (
                x
                for x in (
                    parse_dmarc(txt_join(t)) for t in (await ctx.dns.resolve(f"_dmarc.{dom}", "TXT"))[:5]
                )
                if x
            ),
            None,
        )
        info["dmarc"] = {"present": dmarc is not None, "policy": dmarc.get("p") if dmarc else None}

        upd = mk("email", entity.value, n, email_domain=info, disposable=info["disposable"])
        d.attrs["mail"] = info
        yield d
        yield rel(d, entity, "has_email", n)
        for pref, mx in mx_hosts:
            yield mx
            yield rel(d, mx, "mail_handled_by", n, preference=pref)
        if upd:
            yield upd
