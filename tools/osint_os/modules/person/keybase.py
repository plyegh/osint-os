"""person.keybase: the accounts and domains that somebody proved to be theirs at Keybase (passive).

``GET https://keybase.io/_/api/1.0/user/lookup.json?usernames=<name>``, the public look-up that Keybase
documents and its own client uses, without a login. A proof is a signed statement that stands in the account
itself and names the Keybase user, and Keybase names the account: ``both_ways``. Keybase checked it, this
program did not repeat that.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._accounts import account
from ._common import as_dict, as_list, fetch_json, first, info, mk, rel, s
from ._profiles import linked, profile_of

API = "https://keybase.io/_/api/1.0/user/lookup.json"
_WORKS = 1              # state of a proof that Keybase could see at its last check


class Keybase(Module):
    name = "person.keybase"
    title = "Keybase proofs"
    title_ko = "Keybase 계정 증명"
    description = "Accounts and web sites that the owner of a Keybase user name proved to be theirs."
    description_ko = "Keybase 사용자가 자기 것이라고 증명해 둔 다른 계정과 웹사이트를 조회합니다."
    category = "person"
    input_types = frozenset({"username"})
    output_types = frozenset({"account", "username", "domain", "url"})
    level = "passive"
    hosts = ("keybase.io",)
    rate_per_host = 0.5
    timeout = 45.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n, user = self.name, entity.value.lower()
        if not re.fullmatch(r"[a-z0-9_]{2,16}", user):
            yield info("keybase: no user can have this name (a-z, 0-9 and _, 2 to 16), nothing asked",
                       "not_a_name_there")
            return
        f = await fetch_json(ctx, API, what="keybase", params={"usernames": user}, max_bytes=2_000_000)
        them = as_dict(f.data).get("them") if f else None
        if f is None or not isinstance(them, list):
            raise ModuleError("keybase: unexpected response shape")
        yield f.evidence
        if them in ([], [None]):
            yield info("keybase: no user with this name", "no_result")
            return
        who, ev = as_dict(them[0]), f.evidence.sha256
        if str(as_dict(who.get("basics")).get("username")).lower() != user:
            raise ModuleError("keybase: the answer is not about this name")
        about = as_dict(who.get("profile"))
        acc = account(n, f"https://keybase.io/{user}", "Keybase", user, evidence=ev,
                      display_name=s(about.get("full_name"), 200), bio=s(about.get("bio"), 500),
                      location=s(about.get("location"), 200))
        if acc is None:
            return
        yield acc
        yield rel(entity, acc, "has_account", n, site="Keybase")
        groups = as_dict(as_dict(who.get("proofs_summary")).get("by_presentation_group"))
        proofs = [(str(site), as_dict(p)) for site, rows in groups.items()
                  for p in as_list(rows, 50, "mentions", "links_to")]
        for site, p in first(proofs, 100, "mentions", "links_to"):
            name, url = s(p.get("nametag"), 253), s(p.get("service_url"), 2000) or ""
            works = p.get("state", _WORKS) == _WORKS
            sure = {"certainty": "both_ways" if works else "one_way", "proof": s(p.get("proof_url"), 500),
                    "proof_broken": None if works else True}
            if not name:
                continue
            if p.get("proof_type") in ("dns", "generic_web_site"):
                dom = mk("domain", name, n, evidence=ev)
                if dom:
                    yield dom
                    yield rel(acc, dom, "links_to", n, via="keybase-proof", **sure)
            elif profile_of(url):
                for x in linked(n, acc, url, ev, "keybase-proof", **sure):
                    yield x
            elif other := account(n, url, s(site, 60) or "?", name, evidence=ev, claimed_by=acc.value):
                yield other
                yield rel(acc, other, "mentions", n, via="keybase-proof", **sure)
