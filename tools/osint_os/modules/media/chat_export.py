"""media.chat_export — the user's own export of KakaoTalk, Telegram, WhatsApp or a mailbox (offline).

Gives a summary (period, messages, participants), the participants and the links, addresses and numbers in the
messages. The texts stay in the file: no item, note or evidence repeats one. The kind of file is told by its
content, never by its name; archives are not opened. ``_chat.py`` reads the file, in a child process that is
killed when it takes too long.

A participant of Telegram is an ``account`` with the number of the user (``telegram:user123``), because
two people can have one name and a name can change; the name stands in ``display_name``. KakaoTalk gives a
nickname (``person``), WhatsApp a name of the address book (``person``) or a ``phone``, a mailbox an
``email``. How often somebody wrote belongs to this file, so it is on the relation. A sender can write any
name and date into a mail.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

from ...core import cuts
from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ...core.sandbox import run_worker
from . import _chat
from ._common import mk, rel
from ._files import input_path
from ._notes import REASONS, part, say

TIMEOUT = 60.0


async def analyse_apart(path: str) -> dict[str, Any]:
    res = await run_worker(_chat.__name__, [], stdin=json.dumps({"path": path}).encode(), timeout=TIMEOUT)
    if res.timed_out:
        raise ModuleError(f"the file took longer than {TIMEOUT:g}s to read", code="timeout")
    try:
        out = json.loads(res.stdout) if res.returncode == 0 else None
    except ValueError:
        out = None
    if not isinstance(out, dict):
        raise ModuleError("the file cannot be read within the memory and time limits", code="bad_input")
    if "error" in out:
        raise ModuleError(f"the file cannot be read ({out['error']})", code="bad_input")
    return out


class ChatExport(Module):
    name = "media.chat_export"
    title = "Chat export (KakaoTalk, Telegram, WhatsApp, mailbox)"
    title_ko = "대화 내보내기 (카카오톡, Telegram, WhatsApp, 메일함)"
    description = ("Reads your own export of KakaoTalk or WhatsApp (text), Telegram (JSON) or a mailbox "
                   "(mbox): period, participants, and the links, addresses and numbers in it. The messages "
                   "stay in the file.")
    description_ko = ("직접 내보낸 카카오톡과 WhatsApp(텍스트), Telegram(JSON), 메일함(mbox) 파일에서 기간, "
                      "참여자, 메시지에 나온 링크, 주소, 번호를 찾아요. 메시지 내용은 파일에만 남아요.")
    category = "media"
    input_types = frozenset({"file"})
    output_types = frozenset({"account", "person", "phone", "email", "url", "crypto_address"})
    level = "passive"
    hosts = ()
    timeout = 75.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        path, _ = input_path(entity, 1 << 50)
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
        if size > _chat.MAX_BYTES:
            raise ModuleError(f"file too large ({size} bytes > {_chat.MAX_BYTES})", code="bad_input")
        r = await analyse_apart(str(path))
        kind = r["format"]
        if kind is None:
            yield say("chat_archive" if r.get("archive") else "chat_unsupported")
            return
        people, items = r.pop("people"), r.pop("items")
        ev = await ctx.save_evidence(
            json.dumps({**r, "people": people, "items": items}, ensure_ascii=False, indent=1).encode(),
            content_type="application/json", note=f"{n}: summary without the messages",
            entity_ids=[entity.id])
        yield ev
        more_people = max(0, r["people_total"] - _chat.MAX_PEOPLE)
        if more_people or any(r[k] for k in ("items_left", "unreadable", "long", "stopped", "damaged")):
            cuts.note(" ", 0)           # it was cut in the child process
            yield part()
        if r["stopped"]:
            yield say("chat_stopped", warning=True, limit=REASONS[r["stopped"]][0])
        if r["damaged"]:
            yield say("chat_damaged", warning=True)
        if r["unreadable"]:
            yield say("chat_unreadable", warning=True, count=r["unreadable"])
        if r["long"]:
            yield say("chat_long", warning=True, count=r["long"])
        yield say("chat_summary", messages=r["messages"], people=r["people_total"],
                  format=REASONS["mbox"][0] if kind == "mbox" else kind)
        if r["zone"] == "unknown":
            yield say("chat_dates_unknown", warning=True)
        elif "first" in r:
            yield say("chat_period", first=r["first"].replace("T", " "), last=r["last"].replace("T", " "),
                      zone=REASONS[r["zone"]][0])
        if r["secrets"]:
            yield say("chat_secret", warning=True, count=r["secrets"])
        if more_people:
            yield say("chat_more_people", left=more_people, kept=_chat.MAX_PEOPLE)
        if r["items_left"]:
            yield say("chat_more", left=r["items_left"], kept=len(items))
        keep = {k: v for k, v in r.items() if v and k != "secrets"}
        upd = mk(entity.type, entity.value, n, chat_export={**keep, "messages": r["messages"]},
                 chat_evidence=ev.sha256)
        if upd:
            yield upd
        seen: set[str] = set()
        for p in people:
            e = mk(p["type"], p["value"], n, evidence=ev.sha256,
                   display_name=p["name"] if p["type"] in ("account", "email") else None,
                   site="Telegram" if p["type"] == "account" else None)
            if e is not None and e.id not in seen and e.id != entity.id:
                seen.add(e.id)
                yield e
                yield rel(entity, e, "mentions", n, role="participant", messages=p["messages"],
                          received=p.get("received"))
        for x in items:
            e = mk(x["type"], x["value"], n, evidence=ev.sha256)
            if e is not None and e.id not in seen and e.id != entity.id:
                seen.add(e.id)
                yield e
                yield rel(entity, e, "mentions", n, found_in=entity.value, count=x["count"])
