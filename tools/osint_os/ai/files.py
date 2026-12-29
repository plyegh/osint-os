"""A picture or document that ``open_page`` found at a public address: an item of the case, examined at once.

The bytes stay in the evidence store, where ``web.page`` has put them; the item has no file of its own
(``Case.frame_path`` finds it). The modules that run on it are a fixed list of those that ask nobody: they
read the file in the sandbox without a network, exactly as for a file of the investigator. A model cannot
name a file or a path here: only what this visit has just fetched is read.

A call with several addresses takes up to ``MAX_FILES``, one after another, in the time of one (``Batch``).
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import shutil
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from typing import TYPE_CHECKING, Any

from ..core.entities import Entity, Evidence, Relation, entity_id
from ..core.hosts import live_address, site_of
from ..core.places import near_value
from ..core.store import IMPORTED, from_sender
from ..core.webfile import name_for
from ..core.webrender import host_of
from . import pictures

if TYPE_CHECKING:
    from ..core.case import Case

SECONDS = 150.0                 # for all modules together; what they found until then is in the case
WAIT = 150.0                    # for other runs to end, before that
MAX_FILES = 6                   # taken in one call
MAX_CASE = 500_000_000          # bytes of all that AIs took from web pages into one case, with what was read
MAX_TEXT = 500_000
MAX_SAME, MAX_ON = 5, 5
#: none of them asks anybody; ``run`` checks it again
MODULES = {"image": ("media.exif", "media.hashes", "media.ocr", "media.codes", "media.signature",
                     "media.reverse_image_links"),
           "file": ("media.exif", "media.hashes", "media.document_text", "media.signature")}
PAGE = "web.page"
#: name in the answer -> tags of the file, the first that is there
_FACTS = (("taken", ("DateTimeOriginal",)), ("time_zone", ("OffsetTimeOriginal",)), ("lens", ("LensModel",)),
          ("direction", ("GPSImgDirection",)), ("software", ("CreatorTool", "Software", "Producer")),
          ("author", ("Artist", "Author", "Creator", "OwnerName", "CameraOwnerName")),
          ("last_modified_by", ("LastModifiedBy",)), ("company", ("Company",)), ("copyright", ("Copyright",)),
          ("title", ("Title",)), ("description", ("Description", "ImageDescription")),
          ("comment", ("UserComment",)), ("serial_number", ("SerialNumber", "BodySerialNumber")),
          ("created", ("CreateDate",)), ("modified", ("ModifyDate",)))
PLACE = ("Written in the file, and easily changed. It can be somebody's home: do not follow or report the "
         "place of a private person's pictures unless the request is about that place.")
SAME = ("The same picture says that one page has it from the other or both from a third, not that one person "
        "runs both.")

Collect = Callable[..., Awaitable[dict[str, Any]]]


def _by_content(case: Case, sha256: str) -> str:
    """The item that is this file already: of the investigator, or from another page."""
    rows = case.store._q("SELECT id FROM entities WHERE type IN ('image', 'file') AND"
                         " json_extract(attrs_json, '$.sha256') = ? ORDER BY first_seen LIMIT 1", (sha256,))
    return str(rows[0][0]) if rows else ""


class Batch:
    """The files of one call share its time. They are examined one after another: each sees the ones before
    it (the same picture), and a small computer has one at a time in memory."""

    def __init__(self, most: int = 1) -> None:
        self.left, self.lock = most, asyncio.Lock()
        self.wait, self.seconds = WAIT, SECONDS         # what is left of them

    def room(self) -> bool:
        self.left -= 1
        return self.left >= 0


def why_not(case: Case, data: bytes) -> str:
    """Why this page, picture or file cannot be kept in the case, "" when it can. One that is there needs no
    more room."""
    from ..core.importer import DISK_RESERVE
    if case.store.get_evidence(hashlib.sha256(data).hexdigest()) is not None:
        return ""
    if shutil.disk_usage(case.path).free < len(data) + DISK_RESERVE:
        return "Not taken into the case: there is not enough free disk space on this computer."
    used = case.store._q(
        "SELECT COALESCE(SUM(size), 0) FROM evidence WHERE instr(note, ?) != 1 AND (module = ?"
        " OR sha256 IN (SELECT x.sha256"
        " FROM evidence_links x JOIN evidence_links y ON y.entity_id = x.entity_id JOIN evidence e"
        " ON e.sha256 = y.sha256 WHERE e.module = ? AND substr(x.entity_id, 1, 4) != 'url:'))",
        (IMPORTED, PAGE, PAGE))[0][0]
    if used + len(data) > MAX_CASE:
        return (f"Not taken into the case: what AIs took from web pages into it (pages, pictures, files) has "
                f"{used // 10**6} MB, and {MAX_CASE // 10**6} MB is the most. The investigator can remove "
                "items that are not needed, or add a file by hand.")
    return ""


def settle(case: Case, sha256: str) -> None:
    """The bytes of a file that is an item belong to that alone, also when its address was only looked at
    before or after: else they would stay on the disk when the investigator removes the item."""
    with case.store.tx() as c:
        if c.execute("SELECT 1 FROM evidence_links WHERE sha256 = ? AND (instr(entity_id, 'image:') = 1"
                     " OR instr(entity_id, 'file:') = 1)", (sha256,)).fetchone():
            c.execute("DELETE FROM evidence_links WHERE sha256 = ? AND instr(entity_id, 'url:') = 1",
                      (sha256,))
            c.execute("UPDATE entities SET attrs_json = json_remove(attrs_json, '$.evidence')"
                      " WHERE type = 'url' AND json_extract(attrs_json, '$.evidence') = ?", (sha256,))


def enter(case: Case, page: Mapping[str, Any], shown_on: list[str]) -> tuple[Entity, bool]:
    """(the item of this file, is it new?). ``shown_on``: ids of the pages that show it."""
    store, sha, url, file = case.store, page["evidence"], page["url"], page["file"]
    address = entity_id("url", url)
    with store.tx():
        if known := _by_content(case, sha):
            row = store.get_entity(known) or {}
            ent = Entity(row["type"], row["value"], attrs=dict(row["attrs"]))
        else:
            ent = Entity(file["type"], name_for(url, file["ext"]), sources=[PAGE], attrs={
                "sha256": sha, "size": file["size"], "url": url,
                **({"source_url": shown_on[0].partition(":")[2]} if shown_on else {})})
            store.seed_entity(ent)              # another file of this name: gives it a name of its own
        old = store.get_evidence(sha) or {}
        store.add_evidence(Evidence(sha, PAGE, url, file["mime"], file["size"], entity_ids=[ent.id],
                                    note=str(old.get("note", ""))))
        settle(case, sha)
        store.upsert_relation(Relation(ent.id, address, "derived_from", PAGE))
        for other in shown_on:
            if other != address and store.get_entity(other) is not None:
                store.upsert_relation(Relation(other, address, "links_to", PAGE, {"certainty": "one_way"}))
    return ent, not known


async def run(case: Case, ent: Entity, page: Mapping[str, Any], actor: str,
              collect: Collect, turn: asyncio.Semaphore, batch: Batch) -> dict[str, Any]:
    """What could not be examined, and why: ``{module: reason}``. What was found is in the case."""
    from ..core.registry import default_registry, local_only
    from ..core.runtime import Runtime
    registry = case.registry if case.registry is not None else default_registry()
    names = [m for m in MODULES[ent.type] if m in registry and registry[m].level == "passive"
             and not registry[m].hosts and local_only(registry[m])]
    path = str(case.files.path_for(page["evidence"]))
    target = Entity(ent.type, ent.value, attrs={**ent.attrs, "path": path, "url": page["url"]})
    runtime = Runtime(case_name=case.name, store=case.store, files=case.files, config=case.config,
                      case_settings=case.settings, registry=registry)
    gen = runtime.run(target, input_text=page["url"], modules=names, actor=actor, seed=False)
    skipped: dict[str, str] = {}

    async def noted() -> AsyncIterator[Any]:
        async with contextlib.aclosing(gen):
            async for ev in gen:
                if ev.kind == "log" and ev.data.get("skipped"):         # its program is not installed
                    skipped[ev.module] = str(ev.data.get("reason", ""))[:200]
                yield ev
    if batch.seconds <= 0:
        return {"all": f"not started: the {SECONDS:.0f} seconds for the files of one call were over. The "
                       "file is in the case; open the address again in another call"}
    clock = asyncio.get_running_loop().time
    began = clock()
    try:
        async with asyncio.timeout(batch.wait):
            await turn.acquire()
    except TimeoutError:
        return {"all": f"not started: other runs did not end within {WAIT:.0f} seconds. The file is in the "
                       "case; open the address again later"}
    finally:
        batch.wait -= clock() - began
    began = clock()
    try:
        async with asyncio.timeout(batch.seconds):
            done = await collect(noted(), turn=contextlib.nullcontext())
    except TimeoutError:
        return {"all": f"stopped after {SECONDS:.0f} seconds; what was found until then is here", **skipped}
    finally:
        batch.seconds -= clock() - began
        turn.release()
    return skipped | {str(x["module"]): str(x["message"])[:200] for x in
            [*(n for n in done["notes"] if n["level"] != "info" and n["module"] in names), *done["errors"]]}


def text_of(case: Case, ent: Entity) -> str:
    """The text that a module here has read in it: all of it, not the piece that the item holds."""
    row = case.store.get_entity(ent.id) or {"attrs": {}}
    a, sent = row["attrs"], case.sent_evidence()
    sha = a.get("text_evidence")
    if not isinstance(sha, str) or not (a.get("ocr_text") or a.get("text")):
        return ""
    ev = case.store.get_evidence(sha)
    if ev is None or sent(ev) or ev["module"] not in MODULES[ent.type] or not case.files.verify(sha):
        return ""
    with case.files.path_for(sha).open("rb") as fh:
        return fh.read(4 * MAX_TEXT).decode("utf-8", "replace")[:MAX_TEXT]


def _where(case: Case, eid: str, but: str) -> dict[str, list[str]]:
    """The addresses that a file came from, without ``but``, and the pages that show or link to them. Only
    what was seen on this computer."""
    came = float((case.settings.get("imported") or {}).get("at") or 0.0)

    def ends(about: str, kind: str, mine: str, other: str) -> list[str]:
        return [r[other] for r in case.store.relations(about) if r[mine] == about and r["kind"] == kind
                and r[other].startswith("url:") and r["ts"] > came]
    at = ends(eid, "derived_from", "src", "dst")
    on = dict.fromkeys(x for u in at for x in ends(u, "links_to", "dst", "src"))
    out = {"at": [x[4:] for x in at if x[4:] != but][:MAX_SAME], "on": [x[4:] for x in on][:MAX_ON]}
    return {k: v for k, v in out.items() if v}


def size_of(case: Case, eid: str) -> tuple[int, int] | None:
    """(width, height) of a picture in the case, from the head of its file; None: not known."""
    from ..modules.media._picture import first_size
    try:
        return first_size(pictures.find(case, eid))
    except (ValueError, OSError):
        return None


def _larger(mine: tuple[int, int] | None, other: tuple[int, int] | None) -> dict[str, Any]:
    """The size of the other copy, and which of the two has more pixels."""
    if other is None:
        return {}
    a, b = (x[0] * x[1] if x else 0 for x in (mine, other))
    return {"width": other[0], "height": other[1],
            **({"larger": "this_file" if a > b else "that_one" if b > a else "neither"} if mine else {})}


def _same(case: Case, ent: Entity, url: str, new: bool, size: tuple[int, int] | None) -> list[dict[str, Any]]:
    """This picture, or one that looks like it, elsewhere in the case. ``distance``: 0 is the same file or the
    same look, up to 6 of 64 is a copy that was made smaller or saved again. ``size``: of this one."""
    out = []
    here = _where(case, ent.id, url)
    sites = {site_of(host_of(live_address(x))) for x in here.get("on", ())}
    if not new and (here.get("at") or "path" in ent.attrs) or len(sites) > 1:
        out.append({"entity_id": ent.id, "same_file": True, **here,
                    **({"added_by_investigator": True} if "path" in ent.attrs else {})})
    near = sorted((far if type(far := r["attrs"].get("distance")) is int else 0,    # an archive says anything
                   r["dst"] if r["src"] == ent.id else r["src"],
                   r["attrs"].get("checked_here") is False)
                  for r in case.store.relations(ent.id) if r["attrs"].get("role") == "looks_alike")
    for distance, other, says_archive in near[:MAX_SAME]:
        out.append({"entity_id": other, "distance": distance, **_larger(size, size_of(case, other)),
                    **_where(case, other, ""),
                    **({"only_an_archive_says_so": True} if says_archive else {})})
    return out


def answer(case: Case, ent: Entity, page: Mapping[str, Any], *, new: bool, size: tuple[int, int] | None,
           missing: Mapping[str, str]) -> dict[str, Any]:
    """``file`` of the answer: short, everything else is in ``entity_get``. What only the sender of an
    imported case says about the file is not in it."""
    row = case.store.get_entity(ent.id) or {"attrs": {}}
    a = {k: v for k, v in row["attrs"].items() if k not in from_sender(row["attrs"])}
    out: dict[str, Any] = {"entity_id": ent.id, "kind": page["file"]["kind"], "bytes": page["file"]["size"],
                           "new_in_case": new}
    if size:
        out |= {"width": size[0], "height": size[1]}
    exif = a.get("exif") if isinstance(a.get("exif"), dict) else {}
    if camera := " ".join(str(exif[k]) for k in ("Make", "Model") if exif.get(k)):
        out["camera"] = camera
    out |= {name: v if isinstance(v, int | float) else str(v)[:300] for name, tags in _FACTS
            if (v := next((exif[t] for t in tags if exif.get(t) not in (None, "")), None)) is not None}
    if place := next((r["dst"] for r in case.store.relations(ent.id) if r["kind"] == "located_at"
                      and r["source"] == "media.exif" and r["attrs"].get("checked_here") is not False), ""):
        out |= {"place": place, "place_note": PLACE}
        town = near_value(place.partition(":")[2]) or {}
        if "name" in town:
            out["near"] = {k: town[k] for k in ("name", "region", "km")}
    c2pa = a.get("c2pa") if isinstance(a.get("c2pa"), dict) else {}
    if c2pa:
        out["signature"] = {k: c2pa[k] for k in ("result", "reason", "signer", "tool", "time") if c2pa.get(k)}
    for name in ("ai_generated", "pages", "dates"):
        if a.get(name):
            out[name] = a[name][:20] if isinstance(a[name], list) else a[name]
    if isinstance(a.get("codes"), list) and a["codes"]:
        out["codes"] = a["codes"][:20]
    if same := _same(case, ent, page["url"], new, size):
        out |= {"same_picture" if ent.type == "image" else "same_file": same, "same_note": SAME}
    links = a.get("reverse_image_links")
    if isinstance(links, dict) and (found := {k: v for k, v in links.items() if str(v).startswith("https://")}):
        out["search_elsewhere"] = found
    if missing:
        out["not_checked"] = [{"module": k, "why": v} for k, v in missing.items()]
    return out


def in_short(case: Case, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Makes the answers about files among those of one call short, and gives what holds for all of them once.
    ``same_picture`` is looked up again: the files that came later are in the case now."""
    files, more = [x for x in rows if "file" in x], {}
    for row in rows:
        if "file" in row or row.get("not_taken"):
            for k in ("entity_id", "status", "access", "rendered", "offset", "title", "description"):
                row.pop(k, None)
            if "next_offset" not in row:
                row.pop("text_length", None)
            if not any(row.get("links", {}).values()):
                row.pop("links", None)
            for k in ("text", "emails"):
                if not row.get(k):
                    row.pop(k, None)
    for row in files:
        file = row["file"]
        type_, _, value = file["entity_id"].partition(":")
        known = case.store.get_entity(file["entity_id"]) or {"attrs": {}}
        name, size = "same_picture" if type_ == "image" else "same_file", None
        if "width" in file:
            size = file["width"], file["height"]
        if same := _same(case, Entity(type_, value, attrs=dict(known["attrs"])), row["url"], False, size):
            file[name] = same
            file["same_note"] = SAME
        for k in ("same_note", "place_note"):
            if k in file:
                more[k] = file.pop(k)
        if file.pop("search_elsewhere", None):
            more["search_elsewhere"] = "open the address of one picture alone, with url, for these links"
    gaps: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in files:
        for x in row["file"].get("not_checked", ()):
            gaps.setdefault((x["module"], x["why"]), []).append(row["file"])
    for (module, why), some in gaps.items():            # once, when it holds for every file it is meant for
        meant = [x for x in (r["file"]["entity_id"].partition(":")[0] for r in files)
                 if module == "all" or module in MODULES[x]]
        if 1 < len(some) == len(meant):
            more.setdefault("not_checked_in_any_file", []).append({"module": module, "why": why})
            for file in some:
                file["not_checked"] = [x for x in file["not_checked"] if x["module"] != module]
                if not file["not_checked"]:
                    del file["not_checked"]
    if looks := [x for row in files for x in row.pop("look", {}).get("picture", ())]:
        more["look"] = {"why": "the tool look shows these pictures", "picture": list(dict.fromkeys(looks))}
    return more


def said(file: Mapping[str, Any], text: str) -> str:
    """Everything in the answer that the file itself says: for the hint about text for AI programs."""
    ours = ("place_note", "near", "same_note", "not_checked", "search_elsewhere")
    own = {k: v for k, v in file.items() if k not in ours}
    return f"{text[:100_000]}\n{json.dumps(own, ensure_ascii=False, default=str)[:50_000]}"
