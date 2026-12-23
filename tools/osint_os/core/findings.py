"""Key findings of a case (contract C5): what is worth looking at first, taken from the attributes the
modules stored. One list for the CLI, Studio, the report and the AI gateway.

``findings(case)`` returns ``{id, severity, kind, params, entity_id, module, evidence, status}``.
``params`` is untrusted text. Rules: say what the material says, not what is true; absence ("no
GPS") is never a finding. The id depends only on the kind, the entity and the key of the fact, so
a status set by the investigator survives later runs.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import re
from collections import defaultdict
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .case import Case

STATUSES = ("open", "confirmed", "rejected")
STATUS_KEY = "finding:"             # + id: a row of the case settings table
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


def _hidden(attrs: dict[str, Any], value: str) -> tuple[list[str], str] | None:
    """(code points, what the invisible "tag" letters spell) over the texts of an entity."""
    texts = [value, attrs.get("text"), attrs.get("ocr_text"), attrs.get("hidden_text"),
             *_dict(attrs.get("fields")).values(), *_dict(attrs.get("exif")).values()]
    chars = [c for t in texts if isinstance(t, str) for c in _HIDDEN_RE.findall(t[:100_000])]
    said = attrs.get("hidden_text")
    if not chars and not said:
        return None
    spelled = "".join(chr(ord(c) - 0xE0000) for c in chars if 0xE0020 <= ord(c) < 0xE007F)
    return sorted({f"U+{ord(c):04X}" for c in chars}), _clip(said if isinstance(said, str) else spelled)


def findings(case: Case) -> list[dict[str, Any]]:
    store = case.store
    status = {k[len(STATUS_KEY):]: v for k, v in store.settings().items() if k.startswith(STATUS_KEY)}
    entities = {e["id"]: e for e in store.list_entities(limit=1_000_000)}
    saved: dict[tuple[str, str], list[str]] = defaultdict(list)     # (entity, module) -> sha256
    for ev in store.evidence():
        for eid in ev["entity_ids"]:
            saved[eid, ev["module"]].append(ev["sha256"])
    out: list[dict[str, Any]] = []

    def add(kind: str, severity: str, entity_id: str, module: str, params: dict[str, Any], *, key: str = "",
            subject: str | None = None, evidence: list[str] | None = None) -> None:
        about = entity_id if subject is None else subject
        fid = hashlib.sha256(f"{kind}\0{about}\0{key}".encode()).hexdigest()[:16]
        out.append({"id": fid, "severity": severity, "kind": kind, "params": params, "entity_id": entity_id,
                    "module": module, "evidence": saved[entity_id, module] if evidence is None else evidence,
                    "status": status.get(fid, "open")})

    for (eid, module), err in store.failed_modules().items():
        if eid in entities:
            add("module_failed", "check", eid, module, {
                "module": module, "code": str(err.get("code") or "error"),
                "message": _clip(err.get("message", "")), "input": _clip(entities[eid]["value"])}, key=module)

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for eid, e in entities.items():
        a, name = e["attrs"], _clip(e["value"])
        if e["trust"] != "analyst" and e["type"] in CONTACT_TYPES:
            groups[e["type"]].append(e)
        text_module = "media.ocr" if a.get("ocr_text") else "media.document_text"
        text_ev = [a["text_evidence"]] if isinstance(a.get("text_evidence"), str) else None
        if ai := _dict(a.get("ai_generated")):
            add("ai_generated", "check", eid, "media.exif", {
                "file": name, **{k: _clip(ai[k]) for k in ("tool", "source_type", "basis") if ai.get(k)}})
        if a.get("type_mismatch"):
            add("type_mismatch", "check", eid, "media.exif",
                {"file": name, "detail": _clip(a["type_mismatch"])})
        if hidden := _hidden(a, e["value"]):
            add("hidden_text", "check", eid, text_module if text_ev else (e["sources"] or [""])[-1], {
                "value": name, "characters": hidden[0], "text": hidden[1]}, evidence=text_ev)
        if a.get("disposable") is True:
            add("disposable_email", "check", eid, "person.email_domain", {"email": name})
        for label, value in list(_dict(a.get("fields")).items()):
            group = next((k for k, rx in _LABELS if rx.search(label)), None)
            if group:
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
        tool = next((str(exif[k]) for k in ("CreatorTool", "Software") if exif.get(k)
                     and re.search(r"[^\W\d]{3}", str(exif[k]))), "")      # not a firmware version
        if tool:
            add("edited_with", "info", eid, "media.exif", {
                "file": name, "tool": _clip(tool, 200),
                **({"date": _clip(exif["ModifyDate"], 80)} if exif.get("ModifyDate") else {})})

    for r in store.relations():
        src, dst = entities.get(r["src"]), entities.get(r["dst"])
        if not src or not dst or r["kind"] != "located_at":
            continue
        if src["type"] in ("file", "image") and dst["type"] == "geo":
            lat, _, lon = dst["value"].partition(",")
            add("location", "info", dst["id"], r["source"], {
                "file": _clip(src["value"]), "lat": lat, "lon": lon, "source_id": src["id"]}, key=src["id"],
                evidence=saved[src["id"], r["source"]])
    for type_, group in groups.items():
        first = group[0]
        add("contacts", "info", first["id"], (first["sources"] or [""])[0], {
            "type": type_, "count": len(group), "values": [_clip(e["value"], 200) for e in group[:5]]},
            key=type_, subject="")
    order = {k: i for i, k in enumerate(KINDS)}
    return sorted(out, key=lambda f: (order[f["kind"]], f["entity_id"]))


def set_status(case: Case, finding_id: str, status: str, actor: str) -> dict[str, Any]:
    """The investigator's verdict on one finding; audited."""
    if status not in STATUSES:
        raise ValueError(f"unknown status {status!r} ({'|'.join(STATUSES)})")
    f = next((f for f in findings(case) if f["id"] == finding_id), None)
    if f is None:
        raise LookupError(f"no finding {str(finding_id)[:40]!r}")
    case.store.set_settings({STATUS_KEY + f["id"]: status})
    case.audit_event(actor, "finding.status", {"id": f["id"], "kind": f["kind"], "entity_id": f["entity_id"],
                                               "from": f["status"], "to": status})
    return {**f, "status": status}


# ---------------------------------------------------------------- words for the CLI and the report
KINDS: dict[str, tuple[str, str]] = {       # in display order: kind -> (en, ko)
    "ai_generated": ("{file} says it was made by AI ({tool}; signature not checked)",
                     "{file}: AI로 만든 이미지로 표시돼 있음 ({tool}, 서명은 확인하지 않음)"),
    "type_mismatch": ("{file}: the file type does not match its name ({detail})",
                      "{file}: 파일 형식이 이름과 다름 ({detail})"),
    "hidden_text": ("{value} contains invisible characters {characters} {text}",
                    "{value}: 보이지 않는 문자가 들어 있음 {characters} {text}"),
    "disposable_email": ("{email} is a throw-away e-mail address", "{email}: 일회용 이메일 주소"),
    "module_failed": ("{module} did not finish on {input}: {message}",
                      "{module}: {input} 확인을 끝내지 못함: {message}"),
    "location": ("{file} was taken at {lat}, {lon} according to its metadata",
                 "{file}: 메타데이터에 적힌 촬영 위치 {lat}, {lon}"),
    "document_field": ("{label}: {value} ({file})", "{label}: {value} ({file})"),
    "ocr_text": ("Text in the picture {file}: {text}", "사진 속 글자 ({file}): {text}"),
    "date": ("Date {date} {readings} ({file})", "날짜 {date} {readings} ({file})"),
    "contacts": ("Found: {count} × {type}: {values}", "찾음: {type} {count}개: {values}"),
    "edited_with": ("{file} was saved with {tool} {date}", "{file}: {tool}로 저장됨 {date}"),
}


def describe(f: dict[str, Any], lang: str = "en") -> str:
    """One plain-text line. The values are untrusted: escape or sanitise when showing it."""
    p = dict(f["params"])
    p["tool"] = p.get("tool") or ("unknown tool" if lang != "ko" else "도구 알 수 없음")
    p["readings"] = "(= " + " / ".join(p["readings"]) + ")" if len(p.get("readings") or []) > 1 else ""
    for k in ("characters", "values"):
        p[k] = ", ".join(p.get(k) or [])
    template = KINDS[f["kind"]][lang == "ko"]
    # one pass over the template: values are never read as a format string
    return " ".join(re.sub(r"\{(\w+)\}", lambda m: str(p.get(m[1], "")), template).split())
