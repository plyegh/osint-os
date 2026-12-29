"""What in a case nobody has looked at yet, best first (tool ``leads`` of the AI gateway). Computed from what
the case knows: no network, no language model, and no judgement about what is worth following.

An item is looked at when a page was read at its address or a module that asks somebody about it was run here
with it. What a page or account of the subject names comes before what only has the same name. The subject is
what the investigator entered; ``near`` counts the steps from there along links that somebody made on purpose.
"""
from __future__ import annotations

import collections
import ipaddress
import re
from collections.abc import Iterable, Mapping, Set
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from . import egress
from .backlinks import key
from .findings import SEEN_KEY, STATUS_KEY, verdicts
from .hosts import (
    maybe_role_mailbox,
    role_mailbox,
    shared_address,
    shared_network,
    site_of,
    snapshot_of,
)
from .kr_numbers import business_number
from .module import Module
from .registry import default_registry, local_only, missing_bins
from .store import CHECKED_HERE, IMPORTED, OTHERS
from .webpage import NOTES, VISITOR

if TYPE_CHECKING:
    from .case import Case

PAGE = "web.page"                       # the module of ``open_page``
# among equals in this order; no phone: no module here looks one up, they are only taken apart
TYPES = ("account", "url", "username", "email", "domain", "organization", "certificate", "ip", "image",
         "file", "hash")
MOST = {"certificate": 10, "ip": 10, "organization": 10, "hash": 5}     # of these, in one answer
MAX_TRY = 5
FROM_PAGE = 20, 10                      # links of one page that count: to other sites, within the site
MAX_ITEMS, MAX_RELATIONS = 20_000, 100_000      # of a case: a second or two
REFUSED = ("login", "captcha", "blocked")
# Tiers. ENTERED by the investigator; TIED: named by the subject's own pages and accounts, one step away; FAR:
# more steps, or it only names the subject itself; NAME: the same user name; LOOSE: everything else;
# SERVICE: a name server, a mail server or the host of the network; SENT: only an imported archive says so.
ENTERED, TIED, FAR, NAME, LOOSE, SERVICE, SENT = range(7)

#: relations that say "this belongs to it": from -> to, and those that say it the other way round, too
_FORWARD = frozenset({"links_to", "mentions", "has_email", "same_as", "derived_from", "registered_by",
                      "belongs_to", "has_account", "hosted_on"})
_BOTH = frozenset({"same_as", "derived_from"})
_WHY = {"links_to": "linked_from", "has_email": "email_of", "has_account": "account_of",
        "derived_from": "taken_from", "hosted_on": "host_of"}
#: of many in the infrastructure of a domain: true, but seldom about somebody
_INFRA = frozenset({"subdomain_of", "name_server", "mail_handled_by"})
#: what stands behind a domain, said from the domain: (of the source of the relation, of its target)
_BEHIND = {"issued_for": ("certificate_of", "on_certificate"), "resolves_to": ("resolves_to", "address_of")}

#: what is tried first; the rest follows by name
_FIRST = ("infra.rdap", "infra.wayback", "infra.crtsh", "infra.urlscan", "infra.internetdb", "media.exif",
          "media.ocr")
_READ = re.compile(r"web\.page: HTTP (?:\d+|status unknown), ok\b")       # note on the evidence of a page
#: they make links or numbers and look nothing up
_LOOKS_NOWHERE = re.compile(r"_links$|^media\.(?:hashes|link_info)$")
_FILES = {"media.email_file": {".eml"}, "media.chat_export": {".txt", ".zip", ".csv"},
          "media.frames": {".mp4", ".m4v", ".mov", ".avi", ".mkv", ".webm", ".wmv", ".mpg", ".mpeg", ".3gp"},
          "media.document_text": {".pdf", ".txt", ".md", ".csv", ".json", ".xml", ".html", ".docx", ".xlsx",
                                  ".pptx", ".odt", ".hwp", ".hwpx", ".rtf"}}
#: profiles that these modules read by their interface, by an attribute that only they give
_READ_BY = {"github_id", "did", "account_id"}
_READ_AT = {"person.keybase": "keybase.io", "person.gravatar": "gravatar.com"}

#: first parts of a path below which big sites tell about themselves
_ABOUT_ITSELF = frozenset(
    "about site features legal help docs policies policy privacy terms press login signup register settings "
    "support security pricing enterprise solutions careers jobs business developers intent share sharer "
    "oauth explore topics marketplace trending customer-stories".split())
_HOSTS = _ABOUT_ITSELF | {"api", "blog", "status", "skills", "community", "investor", "partners"}


@dataclass(frozen=True, slots=True)
class Offer:
    """A link on a page that was read here, whose target is not in the case."""
    url: str
    page: str                   # id of the entity of the page
    text: str = ""
    me: bool = False            # rel="me"
    same_site: bool = False


def platform_page(url: str) -> bool:
    """A page that a big site has about itself, not one of its users."""
    from ..modules.person._profiles import _NOT_A_NAME, _host, on_platform, profile_of
    host = _host(url)
    if not on_platform(url):
        name, _, parent = host.partition(".")
        return name in _HOSTS and on_platform(f"https://{parent}/")
    if profile_of(url) is not None:
        return False
    first, _, rest = urlsplit(url).path.strip("/").lower().partition("/")
    return not first or first in _ABOUT_ITSELF or not rest and first in _NOT_A_NAME - {"watch"}


def _mail_host(domain: str) -> bool:
    from ..modules.person.email_domain import DISPOSABLE, FREEMAIL
    return domain in FREEMAIL or domain in DISPOSABLE


class _Modules:
    """Which modules fit an item and may run for an AI without a question."""

    def __init__(self, registry: Mapping[str, type[Module]], web: bool, strict: bool) -> None:
        self.web, self.strict = web, strict
        self.of = {t: sorted((m for m in registry.values() if t in m.input_types and self._asks(m, t)),
                             key=lambda m: (m.name not in _FILES, m.name not in _FIRST, m.name))
                   for t in TYPES}
        self.asks = {t: {m.name for m in some} | {PAGE} for t, some in self.of.items()}
        self.there: dict[str, bool] = {}

    @staticmethod
    def _asks(m: type[Module], type_: str) -> bool:
        return not _LOOKS_NOWHERE.search(m.name) and (type_ in ("image", "file") or not local_only(m))

    def _ready(self, m: type[Module]) -> bool:
        if m.name not in self.there:
            self.there[m.name] = not m.requires_secrets and not missing_bins(m)
        return self.there[m.name]

    def fit(self, e: Mapping[str, Any]) -> list[str]:
        if e["type"] == "ip" and not egress.is_public_ip(ipaddress.ip_address(e["value"])) \
                or e["type"] == "organization" and (business_number(e["value"]) or e["attrs"].get("match")):
            return []                   # nobody to ask; a number, or a name on a list, is no name to look up
        out = []
        for m in self.of[e["type"]]:
            ends = _FILES.get(m.name)
            if m.level != "passive" or ends and PurePosixPath(e["value"]).suffix.lower() not in ends \
                    or m.name == "person.gitxray" and "//github.com/" not in e["value"]:
                continue
            if m.resolves_target and (self.strict or not (self.web or e["trust"] == "analyst")):
                continue
            if self._ready(m):
                out.append(m.name)
        return out[:MAX_TRY]


class _Seen:
    """What was looked at here, by the runs and the evidence of this computer. ``came``: the entry of the
    audit log after which this computer writes, ``since``: when that was."""

    def __init__(self, case: Case, came: int, since: float, asks: Mapping[str, set[str]]) -> None:
        store = case.store
        self.since = since
        self.pages: set[str] = set()            # addresses in one spelling
        self.hosts: set[str] = set()
        self.items: set[str] = set()
        self.refused: dict[str, str] = {}       # address -> login | captcha | blocked
        self.failed: dict[str, str] = {}        # id -> code of the last attempt
        self.failed_at: dict[str, str] = {}     # address -> the same, for a page: also of its account
        ours = {r[0] for r in store._q("SELECT json_extract(params_json, '$.run_id') FROM audit"
                                       " WHERE action = 'run.start' AND seq > ?", (came,))} if came else ()
        for r in store.runs():
            eid = r["entity_id"] or ""
            if came and r["id"] not in ours:
                continue
            done = [x["module"] for x in r["results"] if x.get("outcome") in ("found", "nothing")] \
                if r["results"] else r["modules"] if r["status"] in ("ok", "partial") else []
            if asks.get(eid.partition(":")[0], set()).intersection(done):
                self.items.add(eid)
                if PAGE in done:
                    self._page(eid.partition(":")[2])
        sent = case.sent_evidence()
        for ev in store.evidence():
            if ev["module"] == PAGE and _READ.match(ev["note"]) and not sent(ev):
                self._page(ev["url"])
        how = {NOTES[k]: k for k in REFUSED}
        for (eid, module), err in store.failed_modules(came).items():
            if eid in self.items:
                continue
            code = str(err.get("code") or "error")
            if module == PAGE and code == "blocked":
                self.refused[_key(eid.partition(":")[2])] = how.get(str(err.get("message")), "blocked")
            else:
                self.failed[eid] = code
                if module == PAGE:
                    self.failed_at[_key(eid.partition(":")[2])] = code
        self.items |= {str(r[0]) for r in store._q(
            "SELECT json_extract(params_json, '$.args.picture') FROM audit WHERE action = 'ai.tool'"
            " AND seq > ? AND result LIKE 'ok, picture%'"
            " AND json_extract(params_json, '$.tool') = 'look'", (came,))}

    def _page(self, url: str) -> None:
        k = _key(url)
        self.pages.add(k)
        if "/" not in k:
            self.hosts.add(k)

    def at(self, e: Mapping[str, Any]) -> bool:
        a = e["attrs"]
        if e["id"] in self.items or e["type"] in ("url", "account") and _key(e["value"]) in self.pages:
            return True
        if e["type"] == "account" and e["first_seen"] > self.since:     # an archive can say that, too
            return bool(_READ_BY & a.keys()) or "claimed_by" not in a and any(
                f"//{_READ_AT.get(m, ' ')}/" in e["value"] for m in e["sources"])
        return e["type"] == "domain" and e["value"].removeprefix("www.") in self.hosts


def _key(url: str) -> str:
    try:
        return key(url)
    except ValueError:
        return url


def _said(r: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The attributes of a relation as each of its sources gives them, not what only an archive says."""
    others = r["attrs"].get(OTHERS)
    here = [v for k, v in others.items() if isinstance(v, dict) and not k.startswith(IMPORTED)] \
        if isinstance(others, dict) else []
    return [r["attrs"], *here]


def _of_sender(r: dict[str, Any]) -> dict[str, Any]:
    """A relation that nobody checked here: all of its sources are the sender's, and count alike."""
    others = r["attrs"].get(OTHERS)
    return {**r, "attrs": {**r["attrs"], OTHERS: {k.removeprefix(IMPORTED): v for k, v in others.items()}}} \
        if isinstance(others, dict) else r


def _service(r: Mapping[str, Any]) -> bool:
    """Does this relation only lead to who keeps the network, the names or the mail of a domain running?"""
    kind = r["kind"]
    if kind == "registered_by":
        return not r["src"].startswith("domain:") or all(
            a.get("role") and "registrant" not in str(a["role"]) for a in _said(r))
    via = {"has_email": ("soa", "dmarc"), "links_to": ("spf",)}.get(kind, ())
    return kind in ("name_server", "mail_handled_by") \
        or bool(via) and all(a.get("via") in via for a in _said(r))


class _Behind:
    """What the relations say about certificates, addresses, mailboxes and copies of pages, so that one of
    many is offered and the rest is only counted."""

    def __init__(self, entities: Mapping[str, Mapping[str, Any]], relations: Iterable[Mapping[str, Any]],
                 seen: _Seen) -> None:
        self.icons: set[str] = set()                    # favicons, and their hashes
        self.shared: set[str] = set()                   # addresses in the network of a CDN
        self.mine: set[str] = set()                     # certificates and hashes that are offered
        self.copies: dict[str, tuple[str, str]] = {}    # live address (``_key``) -> (time, newest copy)
        self._to: dict[str, list[Mapping[str, Any]]] = collections.defaultdict(list)
        certs: dict[str, set[str]] = collections.defaultdict(set)       # site -> its certificates
        hashes: dict[str, set[str]] = collections.defaultdict(set)      # file -> its hashes
        for r in relations:
            src, dst, kind = r["src"], r["dst"], r["kind"]
            if dst.startswith(("email:", "organization:")):
                self._to[dst].append(r)
            if src not in entities or dst not in entities:
                continue
            if kind == "issued_for":
                certs[site_of(entities[dst]["value"])].add(src)
            elif kind == "belongs_to" and src.startswith("ip:") and shared_network(
                    entities[dst]["attrs"].get("name")):
                self.shared.add(src)
            elif kind == "derived_from" and src.startswith("hash:"):
                if entities[src]["attrs"].get("kind") == "favicon":
                    self.icons |= {src, dst}
                else:
                    hashes[dst].add(src)
        for some in certs.values():
            if not any(seen.at(entities[x]) for x in some):
                self.mine.add(max(some, key=lambda x: (str(entities[x]["attrs"].get("not_before"))[:19], x)))
        for some in hashes.values():
            if not any(seen.at(entities[x]) for x in some):
                self.mine.add(max(some, key=lambda x: (len(x), x)))
        self.many = set().union(*certs.values(), *hashes.values()) - self.mine
        read: set[str] = set()
        for e in entities.values():
            if e["type"] == "url" and (copy := snapshot_of(e["value"])):
                live = _key(copy[0])
                if seen.at(e):
                    read.add(live)
                self.copies[live] = max(self.copies.get(live, ("", "")), (copy[1], e["value"]))
        self.read = read                                # live addresses of which a copy was read

    def copy_of(self, url: str) -> dict[str, Any]:
        if (live := _key(url)) not in self.copies:
            return {}
        read = {"older_copy_read": True} if live in self.read else {}
        return {"older_copy": self.copies[live][1], **read}

    def why_not(self, e: Mapping[str, Any]) -> str:
        """The name in ``left_out`` for an item that is no lead."""
        eid, kind, value = e["id"], e["type"], e["value"]
        if eid in self.icons:
            return "site_icons"
        if kind == "ip" and (eid in self.shared or shared_address(value)):
            return "shared_addresses"
        if eid in self.many:
            return "more_certificates" if kind == "certificate" else "more_hashes"
        to = self._to.get(eid, ())
        if kind == "organization" and to and all(_service(r) and r["src"].startswith("domain:") for r in to):
            return "service_contacts"
        return "service_contacts" if kind == "email" and self._runs_it(value, to) else ""

    @staticmethod
    def _runs_it(address: str, to: Iterable[Mapping[str, Any]]) -> bool:
        """The mailbox of a registrar, a host or a role. In the SOA record of a small site it can also be the
        owner's own: that one stays."""
        if role_mailbox(address):
            return True
        host = address.rpartition("@")[2]
        return bool(to) and all(_service(r) and (
            r["kind"] == "registered_by" or maybe_role_mailbox(address)
            or not _mail_host(host) and site_of(host) != site_of(r["src"].partition(":")[2])) for r in to)


def _near(ids: Set[str], relations: Iterable[Mapping[str, Any]], stop: set[str]) -> dict[str, int]:
    """Steps from the subject to each item that is tied to it. Both sides say so: no step."""
    out: dict[str, list[tuple[str, int]]] = collections.defaultdict(list)
    for r in relations:
        a, src, dst = r["attrs"], r["src"], r["dst"]
        if _service(r) or src.startswith("hash:"):      # two sites can have the same icon
            continue
        sure = a.get("certainty") == "both_ways" or a.get("redirect") is True or r["kind"] in _BOTH
        # the user name of a tied account is tied; an account that only has the name is not
        name = r["kind"] == "has_account" and src.startswith("username:") and not a.get("certainty")
        if r["kind"] == "archived_as":
            out[src].append((dst, 0))
        elif r["kind"] == "hosted_on" and dst in ids:           # a page of the subject's own domain
            out[dst].append((src, 1))
        if r["kind"] in _FORWARD and not name or sure:
            out[src].append((dst, 0 if sure else 1))
        if sure or name:
            out[dst].append((src, 0 if sure else 1))
    steps, todo = {}, collections.deque((i, 0) for i in sorted(ids))
    while todo:
        eid, n = todo.popleft()
        if eid in stop or n >= steps.get(eid, 1000):
            continue
        steps[eid] = n
        for other, more in out[eid]:
            (todo.append if more else todo.appendleft)((other, n + more))
    return steps


def _reasons(relations: Iterable[Mapping[str, Any]], near: Mapping[str, int], stop: set[str]
             ) -> dict[str, tuple[int, int, str, str]]:
    """Item -> (tier, steps, why, from) of the best relation that leads to it."""
    best: dict[str, tuple[int, int, str, str]] = {}

    def say(eid: str, rank: int, why: str, other: str) -> None:
        if other not in stop:
            best[eid] = min(best.get(eid, (9, 0, "", "")), (rank, near.get(other, 99), why, other))

    def tier(other: str) -> int:
        return TIED if near.get(other, 9) <= 1 else FAR if other in near else LOOSE

    for r in relations:
        a, src, dst, kind = r["attrs"], r["src"], r["dst"], r["kind"]
        sure = a.get("certainty")
        if src == dst or a.get("role") == "looks_alike" or kind == "archived_as":
            continue
        if sure == "both_ways":
            for eid, other in ((src, dst), (dst, src)):
                say(eid, tier(other), "both_ways", other)
        elif kind in _INFRA:
            say(src, LOOSE, kind, dst)
            say(dst, SERVICE if _service(r) else LOOSE, kind, src)
        elif kind in _BEHIND:           # of the subject's own domain; who else is on it is only a hint
            of_src, of_dst = _BEHIND[kind]
            say(src, tier(dst) if kind == "issued_for" else LOOSE, of_src, dst)
            say(dst, tier(src) if kind == "resolves_to" else LOOSE, of_dst, src)
        elif kind == "has_account" and src.startswith("username:") and not sure:
            say(dst, NAME if src in near else LOOSE, "same_name", src)
            say(src, tier(dst), "name_of", dst)
        else:
            why = _WHY.get(kind) or ("named_in_file" if src.startswith(("file:", "image:")) else
                                     "named_on_page" if kind == "mentions" else kind)
            if not src.startswith("hash:"):
                say(dst, SERVICE if _service(r) else tier(src), why, src)
            back = {"links_to": "links_to", "mentions": "names", "hosted_on": "page_of"}.get(kind, kind)
            say(src, FAR if dst in near and sure else LOOSE, back, dst)
    return best


def leads(case: Case, *, web: bool, images: bool = False, limit: int = 30, offers: Iterable[Offer] = (),
          visitors: int = 0, more_links: int = 0) -> dict[str, Any]:
    """``web``, ``images``: may an AI open pages, and see pictures, in this case? ``offers``: links of pages
    that were read lately. ``visitors``: how many links were not among them because visitors left them,
    ``more_links``: because their page had so many. Takes a second or two in a large case: not for the event
    loop."""
    store = case.store
    came, since = store.came_until(), float((store.settings().get("imported") or {}).get("at") or 0.0)
    registry = case.registry if case.registry is not None else default_registry()
    modules = _Modules(registry, web, case.config.tor_strict)
    entities, relations = store.newest(MAX_ITEMS, MAX_RELATIONS)
    relations = [r for r in relations if r["attrs"].get("via") != VISITOR or r["attrs"].get("certainty")]
    relations = [r if r["ts"] > since else _of_sender(r) for r in relations]
    # what an archive says proves nothing: as in backlinks.py
    ours = [r for r in relations if r["attrs"].get(CHECKED_HERE) is not False and r["ts"] > since]
    said = verdicts(n for n in store.notes() if not n["actor"].startswith(IMPORTED))
    left: collections.Counter[str] = collections.Counter(
        visitors=visitors, more_links_on_pages=more_links,
        more_in_case=store.count("entities") - len(entities))
    rejected = _rejected(case, came)
    others = {k for k, v in said.items() if v == "someone_else"}
    stop = others | rejected
    roots = {i for i, e in entities.items() if e["trust"] == "analyst"} \
        or {i for i, e in entities.items() if "input" in e["sources"]}
    roots |= {k for k, v in said.items() if v in ("sure", "likely")}
    near = _near(roots, ours, stop)
    why, whose = _reasons(ours, near, stop), _reasons(relations, near, stop) if since else {}
    seen = _Seen(case, came, since, modules.asks)
    behind = _Behind(entities, relations, seen)
    rows: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    done = set(seen.pages)

    def count_out(eid: str, url: str) -> bool:
        reason = "someone_else" if eid in others else "rejected_by_investigator" if eid in rejected else \
            seen.refused.get(_key(url), "") if url else ""
        if not reason and url and platform_page(url):
            reason = "platform_pages"
        left[reason] += bool(reason)
        return bool(reason)

    for e in sorted(entities.values(), key=lambda e: (e["type"] not in TYPES or TYPES.index(e["type"]))):
        eid, kind, value = e["id"], e["type"], e["value"]
        if kind not in TYPES or seen.at(e):
            continue
        if kind == "domain" and value.startswith("www.") and f"domain:{value[4:]}" in entities:
            continue
        url = value if kind in ("url", "account") else f"https://{value}/" if kind == "domain" else ""
        copy = ""                               # this is an older copy of that address
        if kind == "url" and (old := snapshot_of(value)):
            live = _key(old[0])
            if behind.copies[live][1] != value or live in behind.read or f"url:{old[0]}" in entities \
                    and live not in seen.pages or live in seen.refused:
                continue
            copy = old[0]
        if url and kind != "domain":
            if (k := _key(url)) in done:        # the same address as an account and as a page
                continue
            done.add(k)
        if count_out(eid, url):
            continue
        if kind == "domain" and _mail_host(value):
            left["platform_pages"] += 1
            continue
        if e["trust"] != "analyst" and (reason := behind.why_not(e)):
            left[reason] += 1
            continue
        attempts = (["open_page"] if web and url.startswith(("http://", "https://")) else []) + (
            ["look"] if images and kind == "image" else []) + modules.fit(e)
        if not attempts:
            left["needs_ai_web" if url and not web else "nothing_fits"] += 1
            continue
        tier, steps, reason, other = why.get(eid, (LOOSE, 99, "in_case", ""))
        if copy:
            tier, reason, other = max(tier, LOOSE), "older_copy_of", f"url:{copy}"
        if e["trust"] == "analyst":
            tier, steps, reason, other = ENTERED, 0, "entered", ""
        elif since and (e["attrs"].get(CHECKED_HERE) is False or e["first_seen"] <= since) and eid not in why:
            tier, (_, steps, reason, other) = SENT, whose.get(eid, (0, 99, "in_archive", ""))
        row = {"entity_id": eid, "why": reason, **({"from": other} if other else {}), "try": attempts}
        if kind in ("url", "account") and not copy:
            row |= behind.copy_of(url)
        if failed := seen.failed.get(eid) or kind == "account" and seen.failed_at.get(_key(url)):
            row["failed_before"] = failed
        rows.append(((tier, bool(failed), steps, TYPES.index(kind), e["first_seen"], eid), row))

    offered: set[str] = set()           # with its older copy: that one is no lead of its own then
    of_page: collections.Counter[tuple[str, bool]] = collections.Counter()
    for o in offers if web else ():
        eid, k = f"url:{o.url}", _key(o.url)
        if k in done or eid in entities or f"account:{o.url}" in entities:
            continue
        done.add(k)
        if o.page in stop or count_out(eid, o.url):
            continue
        of_page[o.page, o.same_site] += 1
        if of_page[o.page, o.same_site] > FROM_PAGE[o.same_site]:
            left["more_links_on_pages"] += 1
            continue
        steps = near.get(o.page, 99)
        tier = LOOSE if steps == 99 else TIED if steps <= 1 and not o.same_site else FAR
        rows.append(((tier, False, steps, not o.me, o.same_site, len(rows)), {
            "entity_id": eid, "why": "linked_from", "from": o.page, "try": ["open_page"],
            **({"text": o.text[:80]} if o.text else {}), **behind.copy_of(o.url), "not_in_case": True}))
        offered.add(k)
    rows = [x for x in rows
            if x[1]["why"] != "older_copy_of" or _key(x[1]["from"].partition(":")[2]) not in offered]
    rows.sort(key=lambda x: x[0])
    shown, of_kind = [], collections.Counter[str]()
    for _, row in rows:
        kind = row["entity_id"].partition(":")[0]
        of_kind[kind] += 1
        if of_kind[kind] > MOST.get(kind, len(rows)):
            left["more_of_one_kind"] += 1
        else:
            shown.append(row)
    return {"total": len(shown), "leads": shown[:limit],
            "left_out": {k: n for k, n in sorted(left.items()) if k and n}}


def _rejected(case: Case, came: int) -> set[str]:
    """The items of the lists of contacts that the investigator rejected, not those of who sent the case."""
    settings = case.store.settings()
    here = {r[0] for r in case.store._q("SELECT json_extract(params_json, '$.id') FROM audit"
                                        " WHERE action = 'finding.status' AND seq > ?", (came,))}
    return {eid for k, v in settings.items() if k.startswith(STATUS_KEY) and v == "rejected"
            and (not came or k[len(STATUS_KEY):] in here)
            for eid in settings.get(SEEN_KEY + k[len(STATUS_KEY):]) or ()}
