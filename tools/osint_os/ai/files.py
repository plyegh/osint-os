"""A picture or document that ``open_page`` found at a public address: an item of the case, examined at once.

The bytes stay in the evidence store, where ``web.page`` has put them; the item has no file of its own
(``Case.frame_path`` finds it). The modules that run on it are a fixed list of those that ask nobody: they
read the file in the sandbox without a network, exactly as for a file of the investigator. A model cannot
name a file or a path here: only what this visit has just fetched is read.
"""
from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Mapping
from typing import TYPE_CHECKING, Any

from ..core.entities import Entity, Evidence, Relation, entity_id
from ..core.hosts import live_address, site_of
from ..core.webfile import name_for
from ..core.webrender import host_of

if TYPE_CHECKING:
    from ..core.case import Case

SECONDS = 150.0                 # for all modules together; what they found until then is in the case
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

Collect = Callable[[Any], Awaitable[dict[str, Any]]]


def _by_content(case: Case, sha256: str) -> str:
    """The item that is this file already: of the investigator, or from another page."""
    rows = case.store._q("SELECT id FROM entities WHERE type IN ('image', 'file') AND"
                         " json_extract(attrs_json, '$.sha256') = ? ORDER BY first_seen LIMIT 1", (sha256,))
    return str(rows[0][0]) if rows else ""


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
        store.upsert_relation(Relation(ent.id, address, "derived_from", PAGE))
        for other in shown_on:
            if other != address and store.get_entity(other) is not None:
                store.upsert_relation(Relation(other, address, "links_to", PAGE, {"certainty": "one_way"}))
    return ent, not known


async def run(case: Case, ent: Entity, page: Mapping[str, Any], actor: str,
              collect: Collect) -> dict[str, Any]:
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
    try:
        async with asyncio.timeout(SECONDS):
            done = await collect(gen)
    except TimeoutError:
        return {"all": f"stopped after {SECONDS:.0f} seconds; what was found until then is here"}
    return {str(x["module"]): str(x["message"])[:200] for x in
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


def _same(case: Case, ent: Entity, url: str, new: bool) -> list[dict[str, Any]]:
    """This picture, or one that looks like it, elsewhere in the case. ``distance``: 0 is the same file or the
    same look, up to 6 of 64 is a copy that was made smaller or saved again."""
    out = []
    here = _where(case, ent.id, url)
    sites = {site_of(host_of(live_address(x))) for x in here.get("on", ())}
    if not new and (here.get("at") or "path" in ent.attrs) or len(sites) > 1:
        out.append({"entity_id": ent.id, "same_file": True, **here,
                    **({"added_by_investigator": True} if "path" in ent.attrs else {})})
    near = sorted((r["attrs"].get("distance", 0), r["dst"] if r["src"] == ent.id else r["src"],
                   r["attrs"].get("checked_here") is False)
                  for r in case.store.relations(ent.id) if r["attrs"].get("role") == "looks_alike")
    for distance, other, says_archive in near[:MAX_SAME]:
        out.append({"entity_id": other, "distance": distance, **_where(case, other, ""),
                    **({"only_an_archive_says_so": True} if says_archive else {})})
    return out


def answer(case: Case, ent: Entity, page: Mapping[str, Any], *, new: bool, size: tuple[int, int] | None,
           missing: Mapping[str, str]) -> dict[str, Any]:
    """``file`` of the answer: short, everything else is in ``entity_get``."""
    row = case.store.get_entity(ent.id) or {"attrs": {}}
    a = row["attrs"]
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
    c2pa = a.get("c2pa") if isinstance(a.get("c2pa"), dict) else {}
    if c2pa:
        out["signature"] = {k: c2pa[k] for k in ("result", "reason", "signer", "tool", "time") if c2pa.get(k)}
    for name in ("ai_generated", "pages", "dates"):
        if a.get(name):
            out[name] = a[name][:20] if isinstance(a[name], list) else a[name]
    if a.get("codes"):
        out["codes"] = a["codes"][:20]
    if same := _same(case, ent, page["url"], new):
        out |= {"same_picture" if ent.type == "image" else "same_file": same, "same_note": SAME}
    links = a.get("reverse_image_links")
    if isinstance(links, dict) and (found := {k: v for k, v in links.items() if str(v).startswith("https://")}):
        out["search_elsewhere"] = found
    if missing:
        out["not_checked"] = [{"module": k, "why": v} for k, v in missing.items()]
    return out


def said(file: Mapping[str, Any], text: str) -> str:
    """Everything in the answer that the file itself says: for the hint about text for AI programs."""
    ours = ("place_note", "same_note", "not_checked", "search_elsewhere")
    own = {k: v for k, v in file.items() if k not in ours}
    return f"{text[:100_000]}\n{json.dumps(own, ensure_ascii=False, default=str)[:50_000]}"
