"""person.wikidata — public figures and organizations with a similar name in Wikidata (passive).

``GET https://www.wikidata.org/w/api.php``: ``action=wbsearchentities`` (``search: [{"id", "label",
"description", "aliases"}]``), then ``action=wbgetentities`` for the facts of those items
(https://doc.wikimedia.org/Wikibase/master/php/docs_topics_json.html) and once more for the names of
the linked items. Data: CC0. MediaWiki reports errors as ``{"error": {"code", "info"}}`` with status 200.
The engine's fixed User-Agent names the software only, never the investigator.

A result is a *candidate* (contract D2). It is stored as the ``url`` of the Wikidata item, not as a
person or organization: an entity with the same name would merge into the input and read as identified.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import AsyncIterator
from difflib import SequenceMatcher
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import (
    Fetched,
    as_dict,
    as_list,
    business_note,
    clip,
    dedupe,
    fetch_json,
    first,
    info,
    long_text,
    mk,
    rel,
    s,
    warn,
)

API = "https://www.wikidata.org/w/api.php"
NOTE = "possible match, check it"
MAX_QUERY = 200
LISTED = 50             # the most that one search returns; only their number is used
SEARCHED = 7
SHOWN = 5
MAX_VALUES = 8
HUMAN = "Q5"
DISAMBIGUATION = "Q4167410"
_QID = re.compile(r"Q[1-9]\d{0,11}")
_TIME = re.compile(r"([+-])0*(\d{4,})-(\d\d)-(\d\d)T")

#: statements whose value is another item (its name needs a second request)
ITEMS = {"P31": "instance_of", "P27": "citizenship", "P106": "occupations", "P39": "positions_held",
         "P17": "country", "P159": "headquarters"}
DATES = {"P569": "born", "P570": "died", "P571": "founded"}
TEXTS = {"P1278": "lei", "P2002": "x_username", "P4033": "mastodon", "P12361": "bluesky",
         "P2003": "instagram", "P2013": "facebook", "P2037": "github", "P2397": "youtube_channel"}
WEBSITE = "P856"
ENDED = "P582"

# language whose labels are searched, by the script of the name
_SCRIPTS = (("HANGUL", "ko"), ("HIRAGANA", "ja"), ("KATAKANA", "ja"), ("CJK", "zh"), ("CYRILLIC", "ru"),
            ("ARABIC", "ar"))


def language_of(text: str) -> str:
    names = " ".join(unicodedata.name(c, "") for c in text)
    return next((lang for script, lang in _SCRIPTS if script in names), "en")


def _plain(text: str) -> str:
    """Case, accents, punctuation and word order do not count."""
    t = "".join(c for c in unicodedata.normalize("NFKD", text.casefold()) if not unicodedata.combining(c))
    return " ".join(sorted(re.findall(r"\w+", t)))


def best_name(query: str, names: list[str]) -> tuple[int, str]:
    """(similarity 0-100, name) of the name closest to the query."""
    q = _plain(query)
    scored = [(round(100 * SequenceMatcher(None, q, _plain(x), autojunk=False).ratio()), x) for x in names]
    return max(scored, key=lambda r: r[0], default=(0, ""))


def values(item: dict[str, Any], prop: str) -> list[Any]:
    """Raw values of a property without deprecated statements, preferred ones first."""
    claims = [as_dict(c) for c in as_list(as_dict(item.get("claims")).get(prop), 100)]
    claims = [c for c in claims if c.get("rank") != "deprecated"
              and not (prop == WEBSITE and ENDED in as_dict(c.get("qualifiers")))]
    claims.sort(key=lambda c: c.get("rank") != "preferred")
    snaks = [as_dict(c.get("mainsnak")) for c in claims]
    return [as_dict(x.get("datavalue")).get("value") for x in snaks if x.get("snaktype") == "value"]


def item_ids(item: dict[str, Any], prop: str) -> list[str]:
    ids = [as_dict(v).get("id") for v in values(item, prop)]
    return dedupe(i for i in ids if isinstance(i, str) and _QID.fullmatch(i))


def date(value: Any) -> str | None:
    """Day, month or year, only as precise as Wikidata says."""
    v = as_dict(value)
    m = _TIME.match(v["time"]) if isinstance(v.get("time"), str) else None
    parts = {9: 1, 10: 2, 11: 3}.get(v["precision"]) if isinstance(v.get("precision"), int) else None
    if not m or not parts:
        return None
    return ("-" if m[1] == "-" else "") + "-".join((m[2], m[3], m[4])[:parts])


def _text(item: dict[str, Any], field: str, langs: list[str]) -> str | None:
    texts = as_dict(item.get(field))
    return next((t for t in (s(as_dict(texts.get(lang)).get("value"), 300) for lang in langs) if t), None)


async def _ask(ctx: Context, what: str, max_bytes: int, **params: str) -> Fetched:
    f = await fetch_json(ctx, API, what=f"wikidata {what}", params={"format": "json", **params},
                         max_bytes=max_bytes, timeout=60.0, not_found_ok=False)
    doc = as_dict(f.data if f else None)
    if "error" in doc:
        code = clip(as_dict(doc["error"]).get("code"), 60)
        raise ModuleError(f"wikidata: the service refused the request ({code})",
                          code="rate_limited" if code in ("ratelimited", "maxlag") else "error")
    if f is None or not isinstance(doc.get("search" if what == "search" else "entities"), (list, dict)):
        raise ModuleError("wikidata: unexpected response shape")
    return f


class Wikidata(Module):
    name = "person.wikidata"
    title = "Public figures and organizations (Wikidata)"
    title_ko = "공인과 단체 찾기(Wikidata)"
    description = (
        "Wikidata items with a similar name: dates, positions, official website and accounts. Each one is a "
        "possible match, never an identification: check it. The name is sent to Wikidata."
    )
    description_ko = (
        "이름이 비슷한 Wikidata 항목의 날짜, 직위, 공식 웹사이트와 계정을 가져옵니다. 일치 가능성이 있는 "
        "후보일 뿐 신원 확인이 아니므로 직접 확인하세요. 이름은 Wikidata로 전송돼요."
    )
    category = "person"
    input_types = frozenset({"person", "organization", "keyword"})
    output_types = frozenset({"url"})
    level = "passive"
    hosts = ("www.wikidata.org",)
    rate_per_host = 1.0
    timeout = 120.0
    catalog_refs = ()
    volatile_attrs = ("match",)
    history = True          # the best matches of a search: one that falls out of them is not gone
    probe = ("organization", "Wikimedia Foundation")  # runs Wikidata and is in it

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        query = entity.value
        if (note := long_text(entity, "wikidata") or business_note(entity, "wikidata")) is not None:
            yield note
            return
        if not 2 <= len(query) <= MAX_QUERY:
            raise ModuleError("wikidata: the name is too short or too long", code="bad_input")
        lang = language_of(query)
        langs = dedupe(["en", lang])
        found = await _ask(ctx, "search", 1_000_000, action="wbsearchentities", search=query, type="item",
                           language=lang, uselang="en", limit=str(LISTED))
        yield found.evidence
        listed = {h["id"]: h for h in (as_dict(x) for x in as_list(found.data.get("search"), LISTED))
                  if isinstance(h.get("id"), str) and _QID.fullmatch(h["id"])}
        hits = {q: listed[q] for q in list(listed)[:SEARCHED]}
        if not hits:
            if found.data["search"]:
                raise ModuleError("wikidata: unexpected response shape")
            yield info("wikidata: no item with this name", "no_result")
            return

        details: dict[str, Any] = {}
        labels: dict[str, Any] = {}
        evidence = found.evidence.sha256
        try:
            facts = await _ask(ctx, "facts", 10_000_000, action="wbgetentities", ids="|".join(hits),
                               props="info|labels|aliases|descriptions|claims", languages="|".join(langs))
            yield facts.evidence
            details, evidence = as_dict(facts.data["entities"]), facts.evidence.sha256
            wanted = first(dedupe(i for q in hits for p in ITEMS
                            for i in item_ids(as_dict(details.get(q)), p)[:MAX_VALUES]), 50,
                           *(f"wikidata.{key}" for key in ITEMS.values()))
            if wanted:
                named = await _ask(ctx, "names", 2_000_000, action="wbgetentities", ids="|".join(wanted),
                                   props="labels", languages="|".join(langs))
                yield named.evidence
                labels = as_dict(named.data["entities"])
        except ModuleError as e:
            yield warn(f"wikidata: some details are missing ({e})", "partial")

        shown = 0
        more = len(listed) - len(hits)      # not looked at
        for qid, hit in hits.items():
            item = as_dict(details.get(qid))
            kinds = item_ids(item, "P31")
            if DISAMBIGUATION in kinds:
                continue
            if kinds and ((entity.type == "person") != (HUMAN in kinds)) and entity.type != "keyword":
                continue
            if shown >= SHOWN:
                more += 1
                continue
            label = _text(item, "labels", langs) or s(hit.get("label"), 300)
            names = [label, s(hit.get("label"), 300), s(as_dict(hit.get("match")).get("text"), 300)]
            names += [s(a, 300) for a in as_list(hit.get("aliases"), 1000)]
            for lg in langs:
                names += [s(as_dict(as_dict(item.get("labels")).get(lg)).get("value"), 300)]
                names += [s(as_dict(a).get("value"), 300)
                          for a in as_list(as_dict(item.get("aliases")).get(lg), 1000)]
            score, matched = best_name(query, [x for x in names if x])
            data: dict[str, Any] = {
                "id": qid, "label": label,
                "description": _text(item, "descriptions", langs) or s(hit.get("description"), 300)}
            for prop, key in ITEMS.items():
                data[key] = [_text(as_dict(labels.get(i)), "labels", langs) or i
                             for i in first(item_ids(item, prop), MAX_VALUES, f"wikidata.{key}")]
            for prop, key in DATES.items():
                data[key] = next((d for d in map(date, values(item, prop)) if d), None)
            for prop, key in TEXTS.items():
                data[key] = [x for x in (s(v, 200) for v in first(values(item, prop), MAX_VALUES,
                                                                    f"wikidata.{key}")) if x]
            page = mk("url", f"https://www.wikidata.org/wiki/{qid}", n, evidence=evidence, title=label,
                      note=NOTE, match={"score": score, "matched_name": matched, "list": "Wikidata",
                                        "list_date": s(item.get("modified"), 40)},
                      wikidata={k: v for k, v in data.items() if v})
            if page is None:
                continue
            shown += 1
            yield page
            yield rel(entity, page, "mentions", n, via="wikidata", candidate=True, score=score)
            for site in first(values(item, WEBSITE), 2, "links_to"):
                url = mk("url", site, n, evidence=evidence) if isinstance(site, str) else None
                if url:
                    yield url
                    yield rel(page, url, "links_to", n, via="wikidata-official-website")
        if shown:
            yield info(f"wikidata: {shown} items with a similar name; each is a {NOTE}", "name_only")
        else:
            yield info(f"wikidata: none of the first {len(hits)} items with this name is a {entity.type}",
                       "no_result")
        if more:
            least = "at least " if "search-continue" in found.data else ""
            yield info(f"wikidata: {least}{more} more items match this name and are not shown; add a word to "
                       "the name, or search on wikidata.org", "more_matches")
