"""Ties a page that was read to the accounts and pages of the case that it links to.

Who names whom is the best evidence for "the same person": both sides (``certainty: both_ways``) is strong,
one side (``one_way``) only says what that side claims. A site can link to anybody, and friends
link each other too. Links that visitors left (``rel=ugc``) say nothing about the owner of a page.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

from .entities import Relation
from .store import CHECKED_HERE, Store
from .webpage import Link

MAX_TIES = 30


def key(url: str) -> str:
    """Equal for the usual spellings of one address: scheme, www, a slash at the end."""
    u = urlsplit(url)
    return u.netloc.lower().removeprefix("www.") + u.path.rstrip("/") + ("?" + u.query if u.query else "")


class _Nodes:
    """Accounts (names in capitals or not are one account) and addresses (they are not) of a case."""

    def __init__(self, store: Store) -> None:
        self.accounts = {key(e["value"]).lower(): e["id"]
                         for e in store.list_entities(type="account", limit=5000)}
        self.urls = {key(e["value"]): e["id"] for e in store.list_entities(type="url", limit=5000)}

    def find(self, url: str) -> str | None:
        try:
            k = key(url)
        except ValueError:
            return None
        return self.accounts.get(k.lower()) or self.urls.get(k)


def tie(store: Store, page_url: str, links: Iterable[Link], source: str) -> list[dict[str, Any]]:
    """Relations between the page and what it links to, if that is in the case: ``{from, to, certainty}``."""
    nodes = _Nodes(store)
    here = nodes.find(page_url)
    if here is None:
        return []
    named_by = {r["src"]: r for r in store.relations(here)
                if r["dst"] == here and r["src"] != here and _names(r)}
    came = (store.settings().get("imported") or {}).get("at") or 0.0     # what an archive says proves nothing
    named_by = {k: r for k, r in named_by.items()
                if r["attrs"].get(CHECKED_HERE) is not False and r["ts"] > came}
    own, out, seen = key(page_url).split("/")[0], [], {here}
    for link in links:
        url = link.url
        if link.rel == "ugc" or link.rel and not here.startswith("account:"):
            continue                                    # profile sites put nofollow on every link
        there = nodes.find(url)
        if there is None or there in seen or len(out) >= MAX_TIES:
            continue
        back = named_by.get(there)
        if back is None and key(url).split("/")[0] == own:
            continue                                    # the menu of the same site says nothing
        seen.add(there)
        sure = {"certainty": "both_ways" if back else "one_way"}
        store.upsert_relation(Relation(here, there, "links_to", source, sure))
        if back:
            store.upsert_relation(Relation(back["src"], here, back["kind"], back["source"], sure,
                                           ts=back["ts"]))
        out.append({"from": here, "to": there, **sure})
    return out


def agree(store: Store, row: dict[str, Any]) -> dict[str, Any]:
    """A relation that a module just wrote. When the other side named this one on a page read before, both
    sides say it now, whichever of them was read first."""
    if row["attrs"].get("certainty") != "one_way" or row["kind"] not in ("mentions", "links_to") \
            or not all(x.startswith(("account:", "url:")) for x in (row["src"], row["dst"])):
        return row
    came = (store.settings().get("imported") or {}).get("at") or 0.0
    back = [r for r in store.relations(row["src"]) if r["src"] == row["dst"] and r["dst"] == row["src"]
            and r["kind"] in ("mentions", "links_to") and _names(r)
            and r["attrs"].get(CHECKED_HERE) is not False and r["ts"] > came]
    if not back:
        return row
    sure = {"certainty": "both_ways"}
    for r in back:
        store.upsert_relation(Relation(r["src"], r["dst"], r["kind"], r["source"], sure, ts=r["ts"]))
    return store.upsert_relation(Relation(row["src"], row["dst"], row["kind"], row["source"], sure,
                                          ts=row["ts"]))


def _names(r: Mapping[str, Any]) -> bool:
    """Was this relation read on a page of the source? A hit of a name search is not."""
    return r["attrs"].get("certainty") in ("one_way", "both_ways")
