"""Key findings of a case (contract C5): what is worth looking at first, taken from the attributes the
modules stored. One list for the CLI, Studio, the report and the AI gateway.

``findings(case)`` returns ``{id, severity, kind, params, entity_id, module, evidence, status}``.
``params`` is untrusted text. Rules: say what the material says, not what is true; absence ("no
GPS") is never a finding. The id depends only on the kind, the entity and the key of the fact, so
a status set by the investigator survives later runs. It covers what was seen, not what comes
later: another error, other hidden characters or new contacts are a new, open finding.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from itertools import count
from typing import TYPE_CHECKING, Any

from ._report_modules import REASONS, SECRETS
from .ai_notes import NOT_SEEN
from .hosts import maybe_role_mailbox, role_mailbox
from .kr_numbers import business_number
from .site_findings import site_facts
from .store import CHECKED_HERE, from_sender

if TYPE_CHECKING:
    from .case import Case

STATUSES = ("open", "confirmed", "rejected")
STATUS_KEY = "finding:"             # + id: a row of the case settings table
SEEN_KEY = "finding-seen:"          # + id: the entities a judged list of contacts was made of
CONTACT_TYPES = ("person", "organization", "account", "username", "email", "phone")
MAX_PER_ENTITY = 20                 # dates, labelled fields
_TEXT = 500

# The first group that matches a label decides.
_LABELS: tuple[tuple[str, re.Pattern[str]], ...] = tuple((k, re.compile(p, re.IGNORECASE)) for k, p in (
    ("contact", r"\b(?:tel|telephone|phone|mobile|cell|fax|e-?mail|web ?site|telegram|instagram|whatsapp)\b"
                r"|전화|연락처|휴대폰|핸드폰|이메일|메일|팩스|카카오|텔레그램|인스타"),
    ("date", r"\b(?:date|dob|born|birthday|time|when)\b|생년월일|날짜|일시|일자|시각|기간"),
    ("place", r"\b(?:location|place|address|destination|city|town|village|country|region|residence|hometown"
              r"|last seen|where)\b|장소|위치|주소|목적지|행선지|거주지|소재지|출생지|목격"),
    ("person", r"\b(?:name|person|suspect|victim|client|owner|witness|subject|author|contact|friend|relative"
               r"|father|mother|partner)\b|이름|성명|실종자|피해자|용의자|의뢰인|대상자|보호자|신고자|담당자|작성자"),
))
# Characters that show nothing: zero-width, direction overrides, "tag" copies of ASCII. The joiners
# U+200C/D are left out, emoji and several scripts need them.
_HIDDEN_RE = re.compile("[\u200b\u2060\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
_ZERO_WIDTH_ONLY = re.compile("[\u200b\u2060\ufeff]*")
_ZERO_WIDTH_CODE = re.compile("[\u200b\u200c\u200d\u2060\ufeff]{8}")     # letters written in invisible bits
_TAG_TEXT = re.compile("[\U000e0020-\U000e007e]+")
# The flags of England, Scotland, Wales are a black flag and "gbeng" in tag letters.
_FLAG_RE = re.compile("\U0001f3f4[\U000e0030-\U000e0039\U000e0061-\U000e007a]{3,6}\U000e007f")
# Values of a labelled field that say there is nothing.
_EMPTY = frozenset("- -- . / none null nil n/a na unknown disabled enabled false true no yes off on "
                   "없음 없다 미상 모름 불명 해당없음 해당사항없음 미기재".split())
_LOG_FILE = re.compile(r"\.log(?: \(sha256:\w+\))?$", re.IGNORECASE)
_ATTACHMENT_FLAGS = {"hidden characters in the name": "hidden_name", "double extension": "double_extension",
                     "can run code when opened": "program"}     # media.email_file


def _clip(v: Any, n: int = _TEXT) -> str:
    s = str(v)
    return s if len(s) <= n else s[:n] + "…"


def _dict(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else []


def date_readings(text: str) -> list[str]:
    """ISO forms of a numeric date; two when day and month cannot be told apart (07/12/2024)."""
    m = re.fullmatch(r"(\d{1,4})[-/.](\d{1,2})[-/.](\d{1,4})", text.strip())
    if not m:
        return []
    a, b, c = (int(x) for x in m.groups())
    tries = [(a, b, c)] if len(m[1]) == 4 else [(c, b, a), (c, a, b)]
    out: list[str] = []
    for y, mo, d in tries:
        try:
            iso = dt.date(y, mo, d).isoformat()
        except ValueError:
            continue
        if iso not in out:
            out.append(iso)
    return out


_TAKEN = re.compile(r"(\d{4})[:-](\d{2})[:-](\d{2})[ T](\d{2}):(\d{2})(?::\d{2}(?:\.\d+)?)?"
                    r"\s?(Z|[+-]\d{2}:?\d{2})?")
_ZONE = re.compile(r"([+-])(\d{2}):?(\d{2})")


def taken_at(exif: dict[str, Any], *, picture: bool) -> tuple[str, str] | None:
    """(time, offset) of the picture by the clock of the camera: ("2026-05-01 18:12", "+09:00").
    The offset is "" when the file does not give it, and is never guessed."""
    when = exif.get("DateTimeOriginal") or (exif.get("CreateDate") if picture else None)
    m = _TAKEN.fullmatch(when.strip()) if isinstance(when, str) else None
    if m is None:
        return None
    y, mo, d, h, mi, own = m.groups()
    try:
        dt.datetime(int(y), int(mo), int(d), int(h), int(mi))
    except ValueError:                  # 0000:00:00: the camera did not know it
        return None
    given = exif.get("OffsetTimeOriginal") if exif.get("DateTimeOriginal") else None
    zone = own or (given.strip() if isinstance(given, str) else "")
    z = _ZONE.fullmatch("+00:00" if zone == "Z" else zone)
    return f"{y}-{mo}-{d} {h}:{mi}", f"{z[1]}{z[2]}:{z[3]}" if z and int(z[2]) < 15 and int(z[3]) < 60 else ""


def _hidden(attrs: dict[str, Any], value: str) -> tuple[list[str], str, str] | None:
    """(code points, what the invisible "tag" letters spell, severity) over the texts of an entity."""
    texts = [value, attrs.get("text"), attrs.get("ocr_text"), attrs.get("hidden_text"),
             *_dict(attrs.get("fields")).values(), *_dict(attrs.get("exif")).values()]
    texts = [_FLAG_RE.sub("", t[:100_000]) for t in texts if isinstance(t, str)]
    chars = [c for t in texts for c in _HIDDEN_RE.findall(t)]
    said = attrs.get("hidden_text")
    if not chars and not said:
        return None
    runs = dict.fromkeys(r for t in texts for r in _TAG_TEXT.findall(t))     # fields repeat the text
    spelled = " ".join("".join(chr(ord(c) - 0xE0000) for c in r) for r in runs)
    # a stray zero-width space is what web pages leave behind
    stray = not said and _ZERO_WIDTH_ONLY.fullmatch("".join(chars)) \
        and not any(_ZERO_WIDTH_CODE.search(t) for t in texts)
    return (sorted({f"U+{ord(c):04X}" for c in chars}), _clip(said if isinstance(said, str) else spelled),
            "info" if stray else "check")


def short_time(code: Any) -> str:
    """"00:00:04.100" as "0:04.1"."""
    m = re.fullmatch(r"(\d{2,4}):(\d\d):(\d\d)(?:\.(\d{1,3}))?", str(code)[:40])
    if m is None:
        return _clip(code, 20)
    part = (m[4] or "").rstrip("0")
    head = f"{int(m[1])}:{m[2]}" if int(m[1]) else str(int(m[2]))
    return f"{head}:{m[3]}" + (f".{part}" if part else "")


def _fid(kind: str, about: str, key: str) -> str:
    return hashlib.sha256(f"{kind}\0{about}\0{key}".encode()).hexdigest()[:16]


_VERDICT = re.compile(r"\[(sure|likely|weak|someone_else)\] ")


def verdicts(notes: Iterable[dict[str, Any]]) -> dict[str, str]:
    """Entity -> what an AI said last about it (tool ``record``): sure, likely, weak or someone_else."""
    said: dict[str, str] = {}
    for n in notes:
        if n["actor"].startswith(("ai:", "mcp:")) and (m := _VERDICT.match(n["text"])):
            said[n["entity_id"]] = m[1]
    return said


#: verdict -> words, for a note that an AI wrote (reports; Studio has its own)
SAID: dict[str, tuple[str, str]] = {
    "sure": ("sure", "확실"), "likely": ("likely", "유력"), "weak": ("weak", "약함"),
    "someone_else": ("somebody else", "다른 사람")}


_NOT_SEEN = ("(this address was not opened or seen in this case)", "(이 케이스에서 열거나 본 적이 없는 주소)")


def said_by_ai(note: dict[str, Any], ko: bool) -> dict[str, Any]:
    """The note for a report: ``by_ai`` and its verdict in words when an AI wrote it."""
    if not note["actor"].removeprefix("imported:").startswith(("ai:", "mcp:")):
        return {**note, "by_ai": False, "said": ""}
    text = note["text"]
    m = _VERDICT.match(text)
    for source in note.get("source_not_seen", ()):
        text = text.replace(f"\n{source}{NOT_SEEN}", f"\n{source} {_NOT_SEEN[ko]}")
    return {**note, "by_ai": True, "said": SAID[m[1]][ko] if m else "", "text": text[m.end():] if m else text}


def _contact_lists(type_: str, group: list[dict[str, Any]],
                   seen: dict[str, Any]) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """(key, contacts) for one type: the lists the investigator has judged, then what came since."""
    for n in count():
        key = f"{type_}:{n}" if n else type_
        judged = seen.get(_fid("contacts", "", key))
        if not isinstance(judged, list):
            yield key, group
            return
        known = frozenset(map(str, judged))
        yield key, [e for e in group if e["id"] in known]
        group = [e for e in group if e["id"] not in known]


def findings(case: Case) -> list[dict[str, Any]]:
    return _collect(case)[0]


def _collect(case: Case) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """(findings, entity ids behind each list of contacts)."""
    store = case.store
    settings = store.settings()
    status = {k[len(STATUS_KEY):]: v for k, v in settings.items() if k.startswith(STATUS_KEY)}
    seen = {k[len(SEEN_KEY):]: v for k, v in settings.items() if k.startswith(SEEN_KEY)}
    members: dict[str, list[str]] = {}
    entities = {e["id"]: e for e in store.list_entities(limit=1_000_000)}
    saved: dict[tuple[str, str], list[str]] = defaultdict(list)     # (entity, module) -> sha256
    sent: dict[tuple[str, str], list[str]] = defaultdict(list)
    looked: dict[str, list[float]] = defaultdict(list)              # domain -> when RDAP was asked about it
    since = float(_dict(settings.get("imported")).get("at") or 0.0)
    is_sent = case.sent_evidence()
    for ev in store.evidence():
        for eid in ev["entity_ids"]:
            (sent if is_sent(ev) else saved)[eid, ev["module"]].append(ev["sha256"])
            if ev["module"] == "infra.rdap":
                looked[eid].append(ev["retrieved_at"])
    for key, shas in sent.items():      # of an imported case; once a module ran here, its own evidence counts
        saved.setdefault(key, shas)
    out: list[dict[str, Any]] = []

    relations = store.relations()
    pictures: dict[str, list[str]] = defaultdict(list)      # video -> evidence of the pictures taken from it
    video_of: dict[str, str] = {}                           # picture -> the video it was taken from
    for r in relations:
        if r["kind"] == "derived_from" and r["attrs"].get("role") == "video_frame":
            pictures[r["dst"]] += saved[r["src"], "media.frames"]
            video_of[r["src"]] = r["dst"]
    theirs = {eid: names for eid, e in entities.items() if (names := from_sender(e["attrs"]))}

    def add(kind: str, severity: str, entity_id: str, module: str, params: dict[str, Any], *, key: str = "",
            subject: str | None = None, evidence: list[str] | None = None) -> str:
        fid = _fid(kind, entity_id if subject is None else subject, key)
        if BASIS.get(kind) in theirs.get(entity_id, ()):
            params["checked_here"] = False          # what an imported case says
        out.append({"id": fid, "severity": severity, "kind": kind, "params": params, "entity_id": entity_id,
                    "module": module, "evidence": saved[entity_id, module] if evidence is None else evidence,
                    "status": status.get(fid, "open")})
        return fid

    for (eid, module), err in store.failed_modules().items():
        if eid in entities:
            code, message = str(err.get("code") or "error"), _clip(err.get("message", ""))
            add("module_failed", "check", eid, module, {
                "module": module, "code": code, "message": message, "input": _clip(entities[eid]["value"])},
                key=f"{module}\0{code}\0{message}")

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for eid, e in entities.items():
        a, name = e["attrs"], _clip(e["value"])
        if e["type"] not in ("file", "image"):      # no module looks into another item: an import says so
            a = {k: v for k, v in a.items() if k not in OF_FILES}
        found = set(e["sources"]) - {"input", "ai"}     # not only typed in, by an AI
        if e["trust"] != "analyst" and found and e["type"] in CONTACT_TYPES and not a.get("match") \
                and not (e["type"] == "organization" and business_number(e["value"])):      # D2
            groups[e["type"]].append(e)
        text_module = "media.ocr" if a.get("ocr_text") else "media.document_text"
        text_ev = [a["text_evidence"]] if isinstance(a.get("text_evidence"), str) else None
        _picture(name, a, lambda kind, severity, module, params, key="", evidence=None, eid=eid: add(
            kind, severity, eid, module, params, key=key, evidence=evidence), saved[eid, "media.frames"],
            pictures.get(eid, []))
        if ai := _dict(a.get("ai_generated")):
            checked = _dict(a.get("c2pa")).get("result") in ("valid", "unknown_signer", "altered")
            add("ai_generated", "check", eid, "media.exif", {
                "file": name, **({"signature": "checked"} if checked else {}),
                **{k: _clip(ai[k]) for k in ("tool", "source_type", "basis") if ai.get(k)}})
        if a.get("type_mismatch"):
            add("type_mismatch", "check", eid, "media.exif",
                {"file": name, "detail": _clip(a["type_mismatch"])})
        if hidden := _hidden(a, e["value"]):
            whose = {"checked_here": False} if _hidden(
                {k: v for k, v in a.items() if k not in theirs.get(eid, ())}, e["value"]) != hidden else {}
            add("hidden_text", hidden[2], eid, text_module if text_ev else (e["sources"] or [""])[-1], {
                "value": name, "characters": hidden[0], "text": hidden[1], **whose},
                key=" ".join(hidden[0]) + "\0" + hidden[1], evidence=text_ev)
        if mail := _dict(a.get("email")):
            _mail(name, mail, lambda kind, params, key="", eid=eid: add(
                kind, "check", eid, "media.email_file", params, key=key))
        check = _dict(a.get("sanctions_check"))
        reasons: dict[str, list[str]] = defaultdict(list)
        for miss in map(_dict, _list(check.get("not_checked"))):
            if miss.get("reason") in LIST_REASONS:
                reasons[miss["reason"]].append(_clip(miss.get("list", ""), 40))
        for reason, labels in reasons.items():
            add("list_missing", "check", eid, "person.sanctions", {
                "input": name, "lists": labels, "reason": reason}, key="\0".join([reason, *labels]))
        if isinstance(n := check.get("left_out"), int) and n > 0:
            add("list_left_out", "check", eid, "person.sanctions", {
                "input": name, "count": n, "candidates": check.get("candidates")}, key="left_out")
        for old in _list(check.get("lists")):
            if _dict(old).get("outdated") is True:
                p = {k: _clip(old.get(k, ""), 40) for k in ("list", "list_date")}
                add("list_outdated", "info", eid, "person.sanctions", {
                    "input": name, **p, "days": old.get("age_days")}, key=f"{p['list']}\0{p['list_date']}")
        if a.get("disposable") is True:
            add("disposable_email", "check", eid, "person.email_domain", {"email": name})
        # a log file is full of "name: eth0"; nobody filled it in as a form
        labelled = {} if _LOG_FILE.search(e["value"]) else _dict(a.get("fields"))
        for label, value in list(labelled.items()):
            group = next((k for k, rx in _LABELS if rx.search(label)), None)
            if group and str(value).strip(" .()[]").lower() not in _EMPTY:
                add("document_field", "info", eid, "media.document_text", {
                    "file": name, "label": _clip(label, 80), "value": _clip(value), "group": group},
                    key=label, evidence=text_ev)
        if a.get("ocr_text"):
            add("ocr_text", "info", eid, "media.ocr", {
                "file": name, "text": _clip(a["ocr_text"], 2000), "confidence": a.get("ocr_confidence")},
                evidence=text_ev)
        for d in _list(a.get("dates"))[:MAX_PER_ENTITY]:
            add("date", "info", eid, text_module, {
                "file": name, "date": _clip(d, 80), "readings": date_readings(str(d))},
                key=str(d), evidence=text_ev)
        exif = _dict(a.get("exif"))
        if when := taken_at(exif, picture=e["type"] == "image"):
            time, zone = when
            add("taken", "info", eid, "media.exif", {
                "file": name, "time": time, "zone": zone, "value": f"{time} ({zone})" if zone else time},
                key=f"{time}{zone}")
        tool = next((str(exif[k]) for k in ("CreatorTool", "Software") if exif.get(k)
                     and re.search(r"[^\W\d]{3}", str(exif[k]))), "")      # not a firmware version
        if tool:
            add("edited_with", "info", eid, "media.exif", {
                "file": name, "tool": _clip(tool, 200),
                **({"date": _clip(exif["ModifyDate"], 80)} if exif.get("ModifyDate") else {})})

    facts = list(site_facts(entities, relations, looked, since))
    told: dict[str, set[int]] = defaultdict(set)            # picture -> findings that say already where it is
    for n, x in enumerate(facts):
        if x.kind == "same_picture":
            for i in x.pages:
                told[i].add(n)
    alike: dict[tuple[str, str, bool], list[dict[str, Any]]] = defaultdict(list)
    for r in relations:
        src, dst = entities.get(r["src"]), entities.get(r["dst"])
        if not src or not dst:
            continue
        if r["kind"] == "mentions" and r["source"] == "person.sanctions" and (
                m := _dict(r["attrs"].get("match"))):
            p = {k: _clip(m.get(k, "")) for k in ("matched_name", "list", "list_date", "published", "ref",
                                                  "by")}
            key = f"{p['list']}\0{p['ref']}"       # not the name: a verdict outlives a new alias
            if status.get(_fid("sanctions_candidate", src["id"], key), "open") == "open" and _delisted(
                    _dict(src["attrs"].get("sanctions_check")), p["list"], p["ref"]):
                continue
            sha = r["attrs"].get("evidence")
            add("sanctions_candidate", "check", src["id"], r["source"], {
                "input": _clip(src["value"]), "score": m.get("score"), **p, "candidate_id": dst["id"]},
                key=key,
                evidence=[sha] if isinstance(sha, str) else [])
        if r["kind"] == "links_to" and r["attrs"].get("role") == "looks_alike" \
                and not told.get(src["id"], set()) & told.get(dst["id"], set()):
            far = r["attrs"].get("distance")
            one, two = sorted(video_of.get(i, i) for i in (src["id"], dst["id"]))
            alike[one, two, r["attrs"].get(CHECKED_HERE) is not False].append(
                {"src": src, "dst": dst, "source": r["source"],
                 "distance": far if type(far) is int and 0 <= far <= 64 else None})
        if r["kind"] != "located_at":
            continue
        if src["type"] in ("file", "image") and dst["type"] == "geo":
            lat, _, lon = dst["value"].partition(",")
            add("location", "info", dst["id"], r["source"], {
                "file": _clip(src["value"]), "lat": lat, "lon": lon, "source_id": src["id"],
                **({"checked_here": False} if r["attrs"].get(CHECKED_HERE) is False else {})}, key=src["id"],
                evidence=saved[src["id"], r["source"]])
    for (one, two, here), pairs in alike.items():
        # a scene of a video gives many pictures that look the same: one finding, with the closest of them
        best = min(pairs, key=lambda x: (65 if x["distance"] is None else x["distance"], x["src"]["id"],
                                         x["dst"]["id"]))
        src, dst = best["src"], best["dst"]
        in_video = src["id"] in video_of or dst["id"] in video_of
        framed = {"subject": one, "key": two} if in_video else {"key": dst["id"]}
        if not here:
            framed["key"] += "\0sender"
        add("looks_alike", "info", src["id"], best["source"], {
            "file": _clip(src["value"]), "other": _clip(dst["value"]), "other_id": dst["id"],
            "distance": best["distance"], **({"more": len(pairs) - 1} if len(pairs) > 1 else {}),
            **({} if here else {"checked_here": False})}, **framed,
            evidence=[x for i in (src["id"], dst["id"]) for x in saved[i, "media.frames"]])
    for x in facts:
        add(x.kind, x.severity, x.entity_id, x.module, x.params, key=x.key,
            subject=None if x.kind == "young_domain" else "",
            evidence=x.evidence + [sha for i in x.pages for sha in saved[i, x.module]] or None)
    said = verdicts(store.notes())
    # the mailboxes of registrars and hosts come last
    groups["email"].sort(key=lambda e: role_mailbox(e["value"]) + maybe_role_mailbox(e["value"]))
    for type_, group in groups.items():
        for key, some in _contact_lists(type_, group, seen):
            if some:
                first = some[0]
                left = [e for e in some if said.get(e["id"]) != "someone_else"]
                other = [_clip(e["value"], 200) for e in some if said.get(e["id"]) == "someone_else"][:5]
                fid = add("contacts", "info", first["id"], (first["sources"] or [""])[0], {
                    "type": type_, "count": len(left or some),
                    "values": [_clip(e["value"], 200) for e in (left or some)[:5]],
                    **({"someone_else": other} if other else {})},      # what an AI said, still to be seen
                    key=key, subject="")
                members[fid] = [e["id"] for e in some]
    order = {k: i for i, k in enumerate(KINDS)}
    return sorted(out, key=lambda f: (f["severity"] != "check", order[f["kind"]], f["entity_id"])), members


def _picture(name: str, attrs: dict[str, Any], add: Callable[..., Any], overview: list[str],
             frames: list[str]) -> None:
    """What media.signature, media.codes and media.frames found in one file. No signature is no finding."""
    sig = _dict(attrs.get("c2pa"))
    if kind := {"altered": "signature_altered", "unknown_signer": "signature_unknown",
                "valid": "signature_valid"}.get(str(sig.get("result"))):
        p = {k: _clip(sig[k], 200) for k in ("signer", "tool", "reason", "list_date") if sig.get(k)}
        revoked = p.get("reason") in ("revoked", "invalid")
        add(kind, "check" if kind == "signature_altered" or revoked else "info", "media.signature",
            {"file": name, **p}, key="\0".join((p.get("signer", ""), p.get("reason", ""))))
    for c in [x for x in map(_dict, _list(attrs.get("codes"))) if x][:MAX_PER_ENTITY]:
        what, form = _clip(c.get("kind", ""), 40), _clip(c.get("format", "?"), 40)
        sha = attrs.get("codes_evidence")
        evidence = [sha] if isinstance(sha, str) else None
        if c.get("withheld") is True:
            add("code_secret", "check", "media.codes", {"file": name, "format": form, "content": what},
                f"{form}\0{what}", evidence)
            continue
        shown = c.get("network") if what == "wifi" else c.get("text")
        shown = _clip(shown, 300) if isinstance(shown, str) else ""
        add("code", "check" if c.get("hidden_characters") is True else "info", "media.codes", {
            "file": name, "format": form, "content": what, "text": shown}, f"{form}\0{what}\0{shown}",
            evidence)
    times = [x for x in _list(attrs.get("frame_times")) if isinstance(x, str)]
    if times:
        n = attrs.get("frame_count")
        add("video_frames", "info", "media.frames", {
            "file": name, "count": n if type(n) is int and 0 < n < 10_000 else len(times),
            "times": [short_time(x) for x in sorted(times)[:40]]}, "", [*overview, *frames])


def _delisted(check: dict[str, Any], label: str, ref: str) -> bool:
    """True when the last look into this list no longer gave the candidate (contract X2). A list that
    could not be read then says nothing about it, nor does a look that left entries out."""
    if check.get("left_out"):
        return False
    looked = any(_dict(x).get("list") == label for x in _list(check.get("lists")))
    return looked and isinstance(check.get("refs"), list) and f"{label} {ref}" not in check["refs"]


def _mail(name: str, mail: dict[str, Any], add: Callable[..., Any]) -> None:
    """What ``media.email_file`` noted about one message."""
    signs = [{k: _clip(x[k], 300) for k in ("code", "shown", "real") if x.get(k)}
             for x in _list(mail.get("signs"))[:MAX_PER_ENTITY] if _dict(x) and str(x.get("code")) in SIGNS]
    if any(_dict(x) and not x.get("weak") for x in _list(mail.get("signs"))) and signs:
        add("email_suspicious", {"file": name, "signs": signs})
    for f in _list(mail.get("attachments"))[:50]:
        flags = [_ATTACHMENT_FLAGS[x] for x in _list(_dict(f).get("flags")) if str(x) in _ATTACHMENT_FLAGS]
        if flags:
            add("dangerous_attachment", {"file": name, "name": _clip(f.get("name", ""), 255), "flags": flags},
                f"{f.get('name')}\0{f.get('sha256')}")


def set_status(case: Case, finding_id: str, status: str, actor: str) -> dict[str, Any]:
    """The investigator's verdict on one finding; audited."""
    if status not in STATUSES:
        raise ValueError(f"unknown status {status!r} ({'|'.join(STATUSES)})")
    rows, members = _collect(case)
    f = next((f for f in rows if f["id"] == finding_id), None)
    if f is None:
        raise LookupError(f"no finding {str(finding_id)[:40]!r}")
    row: dict[str, Any] = {STATUS_KEY + f["id"]: status}
    if f["id"] in members:
        row[SEEN_KEY + f["id"]] = None if status == "open" else members[f["id"]]
    case.store.set_settings(row)
    case.audit_event(actor, "finding.status", {"id": f["id"], "kind": f["kind"], "entity_id": f["entity_id"],
                                               "from": f["status"], "to": status})
    return {**f, "status": status}


# ---------------------------------------------------------------- words for the CLI and the report
KINDS: dict[str, tuple[str, str]] = {       # in display order: kind -> (en, ko)
    "signature_altered": (
        "Warning: {file} does not match its signature. It was changed or damaged after {signer} is said to "
        "have signed it",
        "주의: {file} 파일이 서명과 맞지 않음. {signer}이(가) 서명했다고 적힌 뒤에 바뀌었거나 손상됨"),
    "sanctions_candidate": (
        "{input}: possible match on the {list} sanctions list ({date_words}), check it: {matched_name} "
        "(no. {ref}, similarity {score}/100)",
        "{input}: {list} 제재 명단({date_words})에 일치할 수 있는 항목이 있음, 확인 필요: {matched_name} "
        "(번호 {ref}, 유사도 {score}/100)"),
    "list_missing": ("{input} was not checked against: {lists} ({reason_words}). This is no all-clear",
                     "{input}: 다음 명단은 확인하지 못함: {lists} ({reason_words}). 명단에 없다는 뜻이 아님"),
    "list_left_out": ("{input} is a common name: {count} more entries of the sanctions lists hold it "
                      "and are not shown. This is no all-clear; try the full name",
                      "{input}: 흔한 이름이라 제재 명단의 {count}개 항목을 더 보여 주지 않음. "
                      "명단에 없다는 뜻이 아님, 전체 이름으로 다시 확인"),
    "email_suspicious": ("{file} has signs of a forged or phishing mail: {signs}",
                         "{file}: 위조나 피싱이 의심되는 메일: {signs}"),
    "dangerous_attachment": ("{file} carries the attachment {name} ({flags}); do not open it",
                             "{file}: 위험할 수 있는 첨부 파일 {name} ({flags}). 열지 마세요"),
    "code_secret": ("{file} holds a code ({format}) with what looks like a secret: {content_words}. It was "
                    "left out; look at the picture for the rest",
                    "{file}: 코드({format})에 비밀 정보로 보이는 것이 있어서 뺐음: {content_words}. "
                    "나머지는 사진에서 확인할 것"),
    "ai_generated": ("{file} says it was made by AI ({tool}{signature_words})",
                     "{file}: AI로 만든 이미지로 표시돼 있음 ({tool}{signature_words})"),
    "same_business_number": (
        "The Korean business registration number {number} is named on pages of {domains}{rest_words}. It can "
        "be one company, or one copied the number of another: compare with the public register",
        "사업자등록번호 {number}이(가) 여러 사이트에 적혀 있음: {domains}{rest_words}. 같은 회사일 "
        "수도 있고, 한쪽이 다른 회사의 번호를 베꼈을 수도 있음. "
        "국세청이나 공정거래위원회의 공개 조회와 비교할 것"),
    "shared_certificate": (
        "One certificate{since_words} names {domains}. Whoever asked for it controlled all of them then: one "
        "operator, or a service that did it for several customers",
        "인증서 하나에 여러 사이트가 함께 적혀 있음{since_words}: {domains}. 신청한 쪽이 "
        "그때 모두 관리했다는 뜻으로, 한 운영자일 수도 있고 여러 고객을 대신한 업체일 수도 있음"),
    "young_domain": (
        "{domain} was registered on {registered}, {days} days before it was looked at. It has little history "
        "to go by; honest new sites start like this, too",
        "{domain}: {registered}에 등록된 도메인으로, 조회할 때 {days}일째였음. 참고할 이력이 짧다는 "
        "뜻이고, 정상적인 새 사이트도 이렇게 시작함"),
    "type_mismatch": ("{file}: the file type does not match its name ({detail})",
                      "{file}: 파일 형식이 이름과 다름 ({detail})"),
    "hidden_text": ("{value} contains invisible characters {characters} {text}",
                    "{value}: 보이지 않는 문자가 들어 있음 {characters} {text}"),
    "disposable_email": ("{email} is a throw-away e-mail address", "{email}: 일회용 이메일 주소"),
    "module_failed": ("{module} did not finish on {input}: {message}",
                      "{module}: {input} 확인을 끝내지 못함: {message}"),
    "signature_valid": (
        "{file} is signed by {signer} with {tool} and unchanged since. That says who signed, not that the "
        "scene is true (list of known signers of {list_date})",
        "{file}: {signer}이(가) {tool}(으)로 서명했고 그 뒤로 바뀌지 않음. 누가 서명했는지 알려 줄 뿐, "
        "장면이 사실이라는 뜻은 아님 (서명자 목록 {list_date})"),
    "signature_unknown": (
        "{file} is signed and unchanged since, but the signer is not known: {signer_words}. The name "
        "{signer} is only what the file says",
        "{file}: 서명이 있고 그 뒤로 바뀌지 않았지만 서명자를 확인할 수 없음: {signer_words}. "
        "{signer}(이)라는 이름은 파일에 적힌 것일 뿐임"),
    "code": ("{file} holds a code ({format}, {content_words}): {text}",
             "{file} 속 코드 ({format}, {content_words}): {text}"),
    "video_frames": ("{count} pictures were taken from the video {file}, at {times}",
                     "동영상 {file}에서 장면 {count}개를 뽑음. 시각: {times}"),
    "looks_alike": ("{file} looks like {other} (distance {distance} of 64){more_words}. Compare the two "
                    "yourself",
                    "{file}: {other}와(과) 비슷해 보임 (차이 64 중 {distance}){more_words}. "
                    "두 사진을 직접 비교할 것"),
    "shared_ip": (
        "{domains} were seen at the same address {ips}, not always at the same time. One operator can run "
        "them, or a host has put its customers on one server. Anybody can also "
        "point a domain at the address of somebody else",
        "같은 IP 주소({ips})에서 확인된 사이트: {domains}. 시기는 다를 수 있음. 한 운영자일 수도 있고, "
        "호스팅 업체가 여러 고객을 한 서버에 둔 것일 수도 있음. 누구나 자기 도메인을 "
        "남의 IP 주소로 연결해 둘 수도 있음"),
    "same_picture": (
        "{same_words} was taken from pages of {domains}: {file}{near_words}. Sites often share the press "
        "photo of a maker, pictures of a supplier or those of a template, and one can have copied another",
        "여러 사이트의 페이지에 {same_words}이 있음: {domains} ({file}{near_words}). 제조사 홍보 사진이나 "
        "공급업체 사진, 쇼핑몰 템플릿의 사진을 함께 쓰는 일도 흔하고, 한쪽이 가져다 썼을 수도 있음"),
    "same_favicon": (
        "{domains} use the same site icon (favicon): one operator, a copied site, or the standard icon of a "
        "shop program",
        "사이트 아이콘(파비콘)이 같음: {domains}. 운영자가 같거나, 사이트를 베꼈거나, "
        "쇼핑몰 프로그램의 기본 아이콘일 수 있음"),
    "location": ("{file} was taken at {lat}, {lon} according to its metadata",
                 "{file}: 메타데이터에 적힌 촬영 위치 {lat}, {lon}"),
    "taken": ("{file} was taken at {value} by the camera's clock, according to its metadata",
              "{file}: 메타데이터에 적힌 촬영 시각 {value}"),
    "document_field": ("{label}: {value} ({file})", "{label}: {value} ({file})"),
    "ocr_text": ("Text in the picture {file}: {text}", "사진 속 글자 ({file}): {text}"),
    "date": ("Date {date} {readings} ({file})", "날짜 {date} {readings} ({file})"),
    "contacts": ("Found: {count} × {type}: {values}{else_words}",
                 "찾음: {type} {count}개: {values}{else_words}"),
    "list_outdated": ("{input} was checked against an old {list} list: {age_words} ({list_date})",
                      "{input}: 오래된 {list} 명단으로 확인함: {age_words} ({list_date})"),
    "edited_with": ("{file} was saved with {tool} {date}", "{file}: {tool}로 저장됨 {date}"),
}


# The attribute behind a finding: when it came with an imported case, the finding says so.
BASIS = {"signature_altered": "c2pa", "signature_valid": "c2pa", "signature_unknown": "c2pa", "code": "codes",
         "code_secret": "codes",  # nosec B105
         "video_frames": "frame_times", "ai_generated": "ai_generated",
         "type_mismatch": "type_mismatch", "email_suspicious": "email", "dangerous_attachment": "email",
         "document_field": "fields", "ocr_text": "ocr_text", "date": "dates", "taken": "exif",
         "edited_with": "exif"}
#: results that only media modules give, and only for files and pictures
OF_FILES = frozenset(BASIS.values()) | {"text", "hidden_text"}
NOT_HERE = (" (from the sender of the case, not checked here)",
            " (케이스를 보낸 쪽의 결과, 여기서 확인하지 않음)")
CODE_KINDS: dict[str, tuple[str, str]] = {
    "url": ("web address", "웹 주소"), "text": ("text", "글"), "contact": ("contact", "연락처"),
    "email": ("e-mail", "이메일"), "phone": ("phone number", "전화번호"),
    "message": ("message", "문자 메시지"),
    "geo": ("place", "위치"), "wifi": ("Wi-Fi network", "Wi-Fi 네트워크"), "product": ("product", "상품"),
    "crypto": ("crypto address", "암호화폐 주소"), "binary": ("data, not a text", "글이 아닌 데이터"),
}
LIST_REASONS: dict[str, tuple[str, str]] = {        # why a list was not checked
    "missing": ("no copy on this computer", "이 컴퓨터에 명단이 없음"),
    "damaged": ("the copy on this computer is damaged", "이 컴퓨터의 명단이 손상됨"),
    "unsupported": ("these lists do not carry this kind of number or script",
                    "이 명단에는 이런 종류의 번호나 문자가 없음"),
}
# A verdict on a candidate says whether it is the same subject, never that a match is "confirmed" (X3).
SUBJECT_VERDICTS: dict[str, tuple[str, str]] = {
    "confirmed": ("judged by the investigator to be the same subject", "조사자가 같은 대상으로 판단함"),
    "rejected": ("judged by the investigator to be a different subject", "조사자가 다른 대상으로 판단함"),
}
SIGNS: dict[str, tuple[str, str]] = {       # reasons of email_suspicious
    "from_missing": ("no readable sender address", "읽을 수 있는 보낸 사람 주소가 없음"),
    "from_many": ("more than one sender address", "보낸 사람 주소가 둘 이상"),
    "from_malformed": ("malformed sender line", "보낸 사람 줄의 형식이 잘못됨"),
    "from_decoy": ("the sender name shows {shown} but the address is {real}",
                   "보낸 사람 이름에는 {shown}, 실제 주소는 {real}"),
    "reply_to": ("replies go to {shown}, not to {real}", "답장 받는 주소는 {shown}, 보낸 주소는 {real}"),
    "return_path": ("bounces go to {shown}, not to {real}", "반송 도메인은 {shown}, 보낸 도메인은 {real}"),
    "auth_failed": ("sender check failed ({shown})", "발신 도메인 인증 실패 ({shown})"),
    "repeated_header": ("repeated header lines ({shown})", "헤더가 중복됨 ({shown})"),
    "long_header": ("oversized header lines, cut when reading ({shown})",
                    "지나치게 긴 헤더를 잘라서 읽음 ({shown})"),
    "link_text": ("a link shows {shown} but opens {real}",
                  "링크에 보이는 주소는 {shown}, 실제로 여는 곳은 {real}"),
}
ATTACHMENT_FLAGS: dict[str, tuple[str, str]] = {
    "hidden_name": ("hidden characters in the name", "이름에 보이지 않는 문자"),
    "double_extension": ("double extension", "이중 확장자"),
    "program": ("can run code when opened", "열면 프로그램이 실행될 수 있음"),
}


def _fill(template: str, values: dict[str, Any]) -> str:
    """One pass over the template: values are never read as a format string."""
    return re.sub(r"\{(\w+)\}", lambda m: str(values.get(m[1], "")), template)


def describe(f: dict[str, Any], lang: str = "en") -> str:
    """One plain-text line. The values are untrusted: escape or sanitise when showing it."""
    p = dict(f["params"])
    p["tool"] = p.get("tool") or ("unknown tool" if lang != "ko" else "도구 알 수 없음")
    p["readings"] = "(= " + " / ".join(p["readings"]) + ")" if len(p.get("readings") or []) > 1 else ""
    for k in ("characters", "values", "lists", "times", "domains", "ips"):
        p[k] = ", ".join(p.get(k) or [])
    ko = lang == "ko"
    p["since_words"] = "" if not p.get("since") else (
        f" ({p['since']}부터 유효)" if ko else f" (valid from {p['since']})")
    rest = p["count"] - len(f["params"].get("domains") or ()) if isinstance(p.get("count"), int) else 0
    p["rest_words"] = "" if rest < 1 else f" 외 {rest}곳" if ko else f" and {rest} more"
    if f["kind"] == "same_picture":
        far = p.get("distance")
        p["same_words"] = (("The same picture", "같은 사진"), ("Nearly the same picture", "거의 같은 사진"))[
            far is not None][ko]
        p["near_words"] = "" if far is None else f", 차이 64 중 {far}" if ko else f" (distance {far} of 64)"
    p["reason_words"] = LIST_REASONS.get(p.get("reason", ""), ("", ""))[ko]
    p["date_words"] = (f"{'발행일' if ko else 'published'} {p['published']}" if p.get("published")
                       else f"{'받은 날' if ko else 'downloaded'} {p.get('list_date') or '?'}")
    days = p.get("days")
    if isinstance(days, int) and days < 0:
        p["age_words"] = ("받은 날짜가 미래임, 시계 확인 필요" if ko
                          else "its date is in the future, check the clock")
    else:
        p["age_words"] = f"{days}일 지남" if ko else f"{days} days old"
    p["signs"] = "; ".join(_fill(SIGNS[x["code"]][ko], x) for x in p.get("signs") or [])
    p["flags"] = ", ".join(ATTACHMENT_FLAGS[x][ko] for x in p.get("flags") or [])
    p["content_words"] = (CODE_KINDS | SECRETS).get(p.get("content", ""), CODE_KINDS["text"])[ko]
    more = p.get("more")
    p["more_words"] = "" if not more else (
        f", 같은 동영상의 다른 장면 {more}개도 비슷함" if ko
        else f", and so do{'es' if more == 1 else ''} {more} more of the same video")
    other = ", ".join(map(str, p.get("someone_else") or []))
    p["else_words"] = "" if not other else (f" (AI가 다른 사람으로 본 것: {other})" if ko else
                                            f" (somebody else, says an AI: {other})")
    p["signer_words"] = REASONS.get(p.get("reason", ""), REASONS["not_listed"])[ko]
    unsigned = ("; signature not checked", ", 서명은 확인하지 않음")
    p["signature_words"] = "" if p.get("signature") else unsigned[ko]
    if f["kind"] in ("signature_altered", "signature_valid", "signature_unknown"):
        p["signer"] = p.get("signer") or "?"
    said = " ".join(_fill(KINDS[f["kind"]][ko], p).split())
    return said + (NOT_HERE[ko] if p.get("checked_here") is False else "")
