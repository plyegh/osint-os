"""person.sanctions: possible matches in the official OFAC, UN and UK sanctions lists (offline).

The lists are local files (``core.datalists``); the name is never sent anywhere and this module never
downloads. A match is a candidate, never an identification (contract D2): it becomes an entity of its own
whose value ends with the list and its number, so that it cannot merge with the person asked about.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
from collections.abc import AsyncIterator

from ...core.datalists import MAX_WORDS, UPDATE_COMMAND, age_text, as_of, search
from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import business_note, info, mk, rel, warn

NOTE = "possible match, check it: the same name does not mean the same person or company"
_TYPES = {"person": "person", "entity": "organization"}  # ships and aircraft: keyword
_NOT_CHECKED = {        # reason -> (code of the note, words)
    "missing": ("list_missing", f"no copy on this computer: {{}}; get it with: {UPDATE_COMMAND}"),
    "damaged": ("list_damaged",
                f"the copy on this computer is damaged: {{}}; get it again with: {UPDATE_COMMAND}"),
    "unsupported": ("list_unsupported", "this kind of number or script does not occur in: {}"),
}


class Sanctions(Module):
    name = "person.sanctions"
    title = "Sanctions lists (OFAC, UN, UK; offline)"
    title_ko = "제재 명단 확인 (OFAC, UN, 영국, 오프라인)"
    description = (
        "Possible matches for a name, ship (IMO/MMSI) or crypto address in sanctions lists stored on this "
        f"computer; nothing is sent. Get the lists first with: {UPDATE_COMMAND}. A match is not proof of "
        "identity."
    )
    description_ko = (
        "이 컴퓨터에 저장된 제재 명단에서 이름, 선박(IMO/MMSI), 암호화폐 주소와 일치할 수 있는 항목을 "
        f"찾아요. 외부로 전송하지 않아요. 먼저 명단을 받으세요: {UPDATE_COMMAND}. 일치해도 동일인이라는 "
        "증거는 아닙니다."
    )
    category = "person"
    input_types = frozenset({"person", "organization", "keyword", "vessel", "crypto_address"})
    output_types = frozenset({"person", "organization", "keyword"})
    level = "passive"
    hosts = ()
    timeout = 60.0
    catalog_refs = ()
    volatile_attrs = ("sanctions_check.lists", "sanctions_check.not_checked", "match.list_date",
                      "match.published")

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        if (note := business_note(entity, "sanctions")) is not None:
            yield note
            return
        try:
            res = await asyncio.to_thread(search, entity.type, entity.value)
        except ModuleError as e:
            if entity.type != "keyword" or e.code != "bad_input":
                raise
            yield info("sanctions: a text like this is not looked up in the lists",
                       "text_too_long" if len(entity.value.split()) > MAX_WORDS else "not_a_name_there")
            return
        lists, hits, left_out = res["lists"], res["hits"], res["left_out"]
        checked = [{k: m[k] for k in ("list", "list_date", "published", "entries", "age_days", "outdated",
                                      "hits")} for m in lists]
        me = mk(entity.type, entity.value, n, sanctions_check={
            "candidates": len(hits), "refs": [f"{h.list} {h.ref}" for h in hits], "lists": checked,
            "not_checked": res["not_checked"], "left_out": left_out})
        if me is None:
            return
        yield me
        for m in lists:
            if m["outdated"]:
                yield warn(f"sanctions: the {m['list']} list is {age_text(m)}; update it with: "
                           f"{UPDATE_COMMAND}", "list_outdated")
        for reason, (code, why) in _NOT_CHECKED.items():
            if names := ", ".join(x["list"] for x in res["not_checked"] if x["reason"] == reason):
                yield warn(f"sanctions: not checked, {why.format(names)}", code)
        if left_out:
            yield warn(f"sanctions: a common name; {left_out} more entries hold it and are left out"
                       + ("" if hits else ", so this is no all-clear") + "; add another name to narrow it",
                       "partial" if hits else "name_too_common")
        if not lists:
            return
        if not hits:
            if not left_out:
                names = ", ".join(f"{m['list']} ({as_of(m)})" for m in lists)
                yield info(f"sanctions: no candidate in {names}", "no_result")
            return
        found = []
        for h in hits:
            match = {"score": h.score, "matched_name": h.matched_name, "list": h.list,
                     "list_date": h.list_date, "published": h.published, "ref": h.ref, "by": h.by}
            cand = mk(_TYPES.get(h.kind, "keyword"), f"{h.name} [{h.list} {h.ref}]", n, match=match,
                      listed_as=h.kind, program=h.program, details=h.details, note=NOTE)
            if cand is not None:
                found.append((h, match, cand))
        body = {"asked": entity.id, "note": NOTE, "lists": lists,
                "candidates": [dataclasses.asdict(h) for h, _, _ in found]}
        ev = await ctx.save_evidence(
            json.dumps(body, ensure_ascii=False, indent=1).encode(), content_type="application/json",
            entity_ids=[me.id, *(c.id for _, _, c in found)], note=f"{n}: extract from the local lists")
        yield ev
        for _, match, cand in found:
            cand.attrs["evidence"] = ev.sha256
            yield cand
            yield rel(me, cand, "mentions", n, match=match, evidence=ev.sha256)
