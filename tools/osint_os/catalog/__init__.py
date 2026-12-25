"""OSINT OS tool catalog (derived from cipher387/osint_stuff_tool_collection, GPL-3.0).

Public API (docs/contracts/catalog.md)::

    load(path=None) -> dict
    search(q, *, limit=20) -> list[dict]
    suggest_for_types(types, *, limit=15, category=None) -> list[dict]
    browse(q="", group=None, free=False, no_signup=False, kind=None, types=None, offset=0, limit=60) -> dict
    stats() -> dict

Policy (guidelines §6): items flagged ``leak-db``, ``face-recognition`` or ``credentials`` are
never suggested and are hidden from ``search`` unless ``include_restricted=True``; they stay in
the data with the flag visible. Catalog text is untrusted upstream data — callers must escape it
when rendering and wrap it before giving it to an LLM. Pure stdlib.
"""
from __future__ import annotations

import copy
import json
import math
import re
import threading
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from .groups import GROUPS, group_of
from .policy import DEAD, RESTRICTED, link
from .words import Question, Word, read

__all__ = ["DEFAULT_PATH", "GROUPS", "KINDS", "RESTRICTED_FLAGS", "browse", "load", "search", "stats", "suggest_for_types"]

DEFAULT_PATH = Path("/usr/share/osint-os/catalog/catalog.json")
REPO_PATH = Path(__file__).resolve().parents[3] / "data" / "catalog" / "catalog.json"
# Signed data pack installed by `osint-update --data` (preferred when present).
PACK_PATH = Path("/var/lib/osint-os/datapack/current/catalog/catalog.json")
MAX_CATALOG_BYTES = 32 * 1024 * 1024
MAX_QUERY = 200
MAX_LIMIT = 500

#: never suggested (policy §6): breach/leak lookups, face recognition, credential use.
RESTRICTED_FLAGS = frozenset({"leak-db", "face-recognition", "credentials"})
# Same policy, for items whose text upstream does not give them away (policy.py says why for each).
RESTRICTED_IDS = frozenset(RESTRICTED)
KINDS = ("web", "github", "extension", "bot", "other")
#: what the tools page gets of an item
BROWSE_KEYS = ("id", "name", "url", "description", "category", "subcategory", "kind", "input_types", "flags",
               "github", "integration")

_lock = threading.Lock()
_cache: dict[str, tuple[float, dict]] = {}


def _resolve(path: str | Path | None) -> Path:
    if path is not None:
        return Path(path)
    for p in (PACK_PATH, DEFAULT_PATH):
        if p.is_file():
            return p
    return REPO_PATH


def load(path: str | Path | None = None) -> dict:
    """Load and minimally validate a catalog. Cached per (path, mtime); returns a shared dict —
    do not mutate it (``search``/``suggest_for_types`` return copies)."""
    p = _resolve(path)
    st = p.stat()
    if st.st_size > MAX_CATALOG_BYTES:
        raise ValueError(f"catalog too large: {p}")
    key = str(p.resolve())
    with _lock:
        hit = _cache.get(key)
        if hit and hit[0] == st.st_mtime:
            return hit[1]
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise ValueError("invalid catalog: missing items")  # noqa: TRY004 - bad data, not bad type
    items = []
    for it in data["items"]:
        if not isinstance(it, dict) or not isinstance(it.get("id"), str) or not isinstance(it.get("name"), str):
            continue
        it.setdefault("flags", [])
        it.setdefault("input_types", [])
        it.setdefault("description", "")
        it.setdefault("category", "")
        it.setdefault("subcategory", None)
        it.setdefault("integration", None)
        it.setdefault("github", None)
        items.append(it)
    data["items"] = items
    with _lock:
        _cache[key] = (st.st_mtime, data)
    return data


def _items(catalog: dict | None) -> list[dict]:
    return (catalog if catalog is not None else load())["items"]


def is_restricted(item: dict) -> bool:
    return item.get("id") in RESTRICTED_IDS or bool(RESTRICTED_FLAGS.intersection(item.get("flags") or ()))


def is_dead(item: dict) -> bool:
    return item.get("id") in DEAD or "dead" in (item.get("flags") or ())


def _links(items: list[dict], test: Callable[[dict], bool]) -> set[str]:
    """The addresses of the items that ``test`` picks: the policy holds per address, not per entry."""
    return {link(it.get("url")) for it in items if test(it)} - {""}


def _clamp(limit: int) -> int:
    return max(0, min(int(limit), MAX_LIMIT))


def _activity(item: dict, now: datetime | None = None) -> float:
    """0..1 from GitHub stars (log) and recency of the last push."""
    gh = item.get("github") or {}
    stars = gh.get("stars")
    if stars is None or gh.get("archived"):
        return 0.0
    star_part = min(math.log10(int(stars) + 1) / 5.0, 1.0)
    recency = 0.0
    pushed = gh.get("pushed_at")
    if pushed:
        try:
            ts = datetime.fromisoformat(str(pushed))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=UTC)
            days = ((now or datetime.now(UTC)) - ts).days
            recency = max(0.0, 1.0 - days / 730.0)
        except (ValueError, TypeError):
            recency = 0.0
    return 0.5 * star_part + 0.5 * recency


def _rank_bonus(item: dict) -> float:
    score = 0.0
    integ = item.get("integration")
    if integ:
        score += 3.0 if not integ.get("planned") else 2.2   # > hidden-gem + max activity (2.0)
    flags = set(item.get("flags") or ())
    if "hidden-gem" in flags:
        score += 1.0
    if "paid" in flags:
        score -= 0.3
    if "registration" in flags:
        score -= 0.2
    score += _activity(item)
    return score


def _public(item: dict, score: float) -> dict:
    out = copy.deepcopy(item)
    out["score"] = round(score, 4)
    return out


def suggest_for_types(types: list[str], *, limit: int = 15, category: str | None = None,
                      catalog: dict | None = None) -> list[dict]:
    """Catalog items that accept any of ``types`` (entity types), best first.

    Never returns restricted (leak-db / face-recognition / credentials) or dead items.
    Ranking: input-type match, integrated first, hidden gems boosted, then GitHub activity."""
    wanted = {str(t).strip().lower() for t in types if str(t).strip()}
    if not wanted:
        return []
    cat = category.strip().lower() if category else None
    scored = []
    items = _items(catalog)
    closed = _links(items, is_restricted) | _links(items, is_dead)
    for it in items:
        if is_restricted(it) or is_dead(it) or link(it.get("url")) in closed:
            continue
        if cat and it.get("category", "").lower() != cat:
            continue
        accepts = set(it.get("input_types") or ())
        matched = wanted & accepts
        if not matched:
            continue
        # precision: tools specialised in the asked type rank above generic multi-type ones
        match = 3.0 * len(matched) / len(wanted) + 1.0 * len(matched) / max(len(accepts), 1)
        scored.append((match + _rank_bonus(it), it["id"], it))
    return _best(scored, limit)


def _best(scored: list[tuple[float, str, dict]], limit: int) -> list[dict]:
    """The best rows. Upstream lists some links under several headings: each link once."""
    out: list[dict] = []
    seen: set[str] = set()
    for sc, id_, it in sorted(scored, key=lambda s: (-s[0], s[1])):
        if len(out) >= _clamp(limit):
            break
        link = str(it.get("url") or id_).rstrip("/")
        if link not in seen:
            seen.add(link)
            out.append(_public(it, sc))
    return out


_TOKEN_RE = re.compile(r"[\w.+#/-]+", re.UNICODE)


def _tokens(q: str) -> list[str]:
    return [t.lower() for t in _TOKEN_RE.findall(unicodedata.normalize("NFC", str(q)[:MAX_QUERY]))][:20]


def _word_score(word: Word, name: str, section: str, desc: str) -> float:
    """How well one word of the question fits; 0: not at all. A pattern is a set of synonyms."""
    if isinstance(word, str):
        def has(text: str) -> bool:
            return word in text
    else:
        def has(text: str) -> bool:
            return word.search(text) is not None
    return 6 if word == name else 4 if has(name) else 2 if has(section) else 1 if has(desc) else 0


def _word_scores(it: dict, words: list[Word]) -> list[float]:
    name = it.get("name", "").lower()
    desc = it.get("description", "").lower()
    types = " ".join(it.get("input_types") or ())
    section = f"{it.get('category', '')} {it.get('subcategory') or ''}\n{types}".lower()
    return [_word_score(w, name, section, desc) for w in words]


def _text_score(it: dict, words: list[Word]) -> float | None:
    """None when one of the words is nowhere in the item."""
    scores = _word_scores(it, words)
    return sum(scores) if all(scores) else None


def search(q: str, *, limit: int = 20, include_restricted: bool = False,
           catalog: dict | None = None) -> list[dict]:
    """Case-insensitive keyword search over name, description, category and subcategory.

    All query tokens must match. Restricted items are excluded unless ``include_restricted``."""
    tokens = _tokens(q)
    if not tokens:
        return []
    scored = []
    items = _items(catalog)
    closed, gone = _links(items, is_restricted), _links(items, is_dead)
    for it in items:
        if not include_restricted and (is_restricted(it) or link(it.get("url")) in closed):
            continue
        score = _text_score(it, tokens)
        if score is not None:
            if is_dead(it) or link(it.get("url")) in gone:
                score -= 3
            scored.append((score + _rank_bonus(it), it["id"], it))
    return _best(scored, limit)


def _matches(items: list[dict], question: Question) -> tuple[list[tuple[float, dict]], list[str]]:
    """Items with every word that is understood, or else with the most of them; and the words left out."""
    rows = [(_word_scores(it, question.words), it) for it in items]
    if not question.words:
        return [(0.0, it) for it in items], question.ignored
    # a plain word that is nowhere in the catalog says nothing, as long as another one does
    use = [i for i in range(len(question.words)) if any(sc[i] for sc, _ in rows)]
    lost = [str(w) for i, w in enumerate(question.words) if i not in use and isinstance(w, str)]
    best = max((sum(1 for i in use if sc[i]) for sc, _ in rows), default=0)
    if not best:
        return [], question.ignored
    return ([(sum(sc), it) for sc, it in rows if sum(1 for i in use if sc[i]) == best], question.ignored + lost)


def browse(q: str = "", group: str | None = None, free: bool = False, no_signup: bool = False,
           kind: str | None = None, types: list[str] | None = None, offset: int = 0, limit: int = 60,
           *, catalog: dict | None = None) -> dict:
    """The tools page: ``{total, items, groups, types, ignored, none}`` (docs/contracts/catalog.md).
    ``groups`` counts all ten, without the filter ``group``.

    Restricted and dead items are never in it, nor what ``groups.py`` leaves out. ``free`` and ``no_signup`` drop
    what the source list marks as paid or needing an account; it does not mark all of them."""
    if group is not None and group not in GROUPS:
        raise ValueError("unknown group")
    if kind is not None and kind not in KINDS:
        raise ValueError("unknown kind")
    question = read(_tokens(q))
    unwanted = ({"paid"} if free else set()) | ({"registration"} if no_signup else set())
    wanted = set(types or ())
    everything = _items(catalog)
    closed = _links(everything, is_restricted) | _links(everything, is_dead)
    open_items: list[dict] = []
    for it in [] if question.none else everything:
        url = str(it.get("url") or "")
        if not (group_of(it["category"], it["subcategory"], url) is None or is_restricted(it) or is_dead(it)
                or link(url) in closed or unwanted.intersection(it["flags"])
                or kind and it.get("kind") != kind or wanted and not wanted.intersection(it["input_types"])
                or not url.lower().startswith(("https://", "http://"))):
            open_items.append(it)
    matched, ignored = _matches(open_items, question)
    found: list[tuple[float, str, str, dict]] = []
    for score, it in matched:                   # opens in a browser, without a terminal: first
        home = group_of(it["category"], it["subcategory"], it["url"]) or "other"
        easy = (1 if question.words else 3) if it.get("kind") == "web" else 0
        found.append((score + _rank_bonus(it) + easy, it["id"], home, it))
    found.sort(key=lambda f: (-f[0], f[1]))
    seen: set[tuple[str, str]] = set()          # upstream lists some links under several headings
    counts = dict.fromkeys(GROUPS, 0)
    rows: list[dict] = []
    for _, _, home, it in found:
        address = it["url"].rstrip("/")
        if (home, address) not in seen:
            seen.add((home, address))
            counts[home] += 1
        if group in (None, home) and ("", address) not in seen:
            seen.add(("", address))
            rows.append(it)
    start = max(0, int(offset))
    page = rows[start:start + _clamp(limit)]
    return {"total": len(rows), "items": [copy.deepcopy({k: it.get(k) for k in BROWSE_KEYS}) for it in page],
            "groups": counts, "types": question.types, "ignored": ignored, "none": question.none}


def stats(catalog: dict | None = None) -> dict:
    """Counts per category / kind / flag / input type, plus totals."""
    data = catalog if catalog is not None else load()
    items = data["items"]
    closed = _links(items, is_restricted)
    by_cat: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    by_flag: dict[str, int] = {}
    by_type: dict[str, int] = {}
    github = enriched = integrated = restricted = 0
    for it in items:
        by_cat[it.get("category", "")] = by_cat.get(it.get("category", ""), 0) + 1
        by_kind[it.get("kind", "")] = by_kind.get(it.get("kind", ""), 0) + 1
        for f in it.get("flags") or ():
            by_flag[f] = by_flag.get(f, 0) + 1
        for t in it.get("input_types") or ():
            by_type[t] = by_type.get(t, 0) + 1
        gh = it.get("github") or {}
        if gh.get("repo"):
            github += 1
            if gh.get("stars") is not None:
                enriched += 1
        if it.get("integration"):
            integrated += 1
        if is_restricted(it) or link(it.get("url")) in closed:
            restricted += 1
    return {
        "items": len(items),
        "categories": len(by_cat),
        "github_items": github,
        "github_enriched": enriched,
        "integrated": integrated,
        "restricted": restricted,
        "by_category": dict(sorted(by_cat.items(), key=lambda kv: (-kv[1], kv[0]))),
        "by_kind": dict(sorted(by_kind.items())),
        "by_flag": dict(sorted(by_flag.items())),
        "by_input_type": dict(sorted(by_type.items())),
        "source": data.get("source", {}),
    }
