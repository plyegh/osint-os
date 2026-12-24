"""Case reports (HTML, Markdown, JSON). Every collected string is untrusted:

* HTML: Jinja2 autoescape, self-contained (inline CSS, no JS, no external resources, strict CSP,
  no hyperlinks built from collected data).
* Markdown: every expression is rendered through ``finalize`` as an inline code span (with
  ``|`` escaped for tables), so collected text cannot create links, images, HTML or headings.
  Only template-authored strings marked with ``MdSafe`` bypass this.
"""
from __future__ import annotations

import datetime as dt
import io
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING, Any

import jinja2

from .. import __version__
from .detect import mask_sensitive
from .findings import SUBJECT_VERDICTS, describe
from .fsutil import write_private
from .watch import role_of

if TYPE_CHECKING:
    from .case import Case

FORMATS = {"html": "html", "md": "md", "json": "json"}
_CTRL_RE = re.compile("[" + re.escape("".join(map(chr, [*range(0x20), 0x7F, 0x2028, 0x2029]))) + "]+")
_MAX_CELL = 500


class MdSafe(str):
    """A template-authored string that must not be code-spanned."""


def iso(ts: Any) -> str:
    try:
        return dt.datetime.fromtimestamp(float(ts), dt.UTC).strftime("%Y-%m-%d %H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def md_code(value: Any, limit: int = _MAX_CELL) -> str:
    """Render any value as an inert Markdown inline code span."""
    if isinstance(value, MdSafe):
        return str(value)
    if value is None:
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    s = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
    s = _CTRL_RE.sub(" ", s)
    if len(s) > limit:
        s = s[:limit] + "…"
    s = s.replace("|", "\\|")
    if not s.strip():
        return ""
    longest = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (longest + 1)
    return f"{fence} {s} {fence}"


# Headings and fixed words; the collected data itself is never translated.
WORDS: dict[str, tuple[str, str]] = {
    "report": ("OSINT OS report", "OSINT OS 보고서"),
    "untrusted": ("All collected values below are untrusted data from third parties. They are shown as text "
                  "only; nothing in this report is a link or executable content.",
                  "아래의 수집한 값은 모두 확인되지 않은 외부 자료입니다. 글자로만 보여 주며, "
                  "이 보고서에는 링크나 실행되는 내용이 없습니다."),
    "findings": ("Key findings", "핵심 발견"),
    "findings_note": ("Taken from the material automatically. A finding is a fact only once it is marked "
                      "confirmed. Rejected findings are left out.",
                      "자료에서 자동으로 뽑은 내용입니다. '확인함'으로 표시된 것만 확인된 사실입니다. "
                      "제외한 항목은 싣지 않았습니다."),
    "to_check": ("To check", "확인할 것"), "info": ("Information", "정보"),
    "open": ("not verified", "미확인"), "confirmed": ("confirmed", "확인함"),
    "finding": ("Finding", "내용"), "status": ("Status", "상태"), "kind": ("Kind", "구분"),
    "no_findings": ("No key findings.", "핵심 발견이 없습니다."),
    "notes": ("Analyst notes", "조사자 메모"), "note": ("Note", "메모"), "about": ("About", "대상"),
    "no_notes": ("No notes.", "메모가 없습니다."),
    "summary": ("Case summary", "사건 요약"), "field": ("Field", "항목"), "value": ("Value", "값"),
    "title": ("Title", "제목"), "name": ("Name", "이름"), "description": ("Description", "설명"),
    "created": ("Created", "만든 때"), "llm": ("External LLM allowed", "외부 AI 사용 허용"),
    "yes": ("yes", "예"), "no": ("no", "아니요"),
    "counts": ("Entities / relations / evidence / runs", "항목 / 관계 / 근거 / 실행"),
    "audit": ("Audit chain", "감사 기록"), "verified": ("VERIFIED", "이상 없음"),
    "broken": ("BROKEN", "손상됨"),
    "scope": ("Scope", "조사 범위"),
    "no_scope": ("No scope defined (active collection disabled).", "정한 범위가 없습니다(대상 스캔 불가)."),
    "entities": ("Entities", "항목"), "no_entities": ("No entities.", "항목이 없습니다."),
    "trust": ("Trust", "출처 구분"), "sources": ("Sources", "출처"),
    "last_seen": ("Last seen", "마지막 확인"),
    "attributes": ("Attributes", "속성"),
    "relations": ("Relations", "관계"), "no_relations": ("No relations.", "관계가 없습니다."),
    "source": ("Source", "시작"), "target": ("Target", "대상"), "module": ("Module", "모듈"),
    "evidence": ("Evidence", "근거"), "no_evidence": ("No evidence.", "근거가 없습니다."),
    "type": ("Type", "형식"), "size": ("Size", "크기"), "retrieved": ("Retrieved", "받은 때"),
    "timeline": ("Timeline", "시간순 기록"), "time": ("Time", "때"), "event": ("Event", "일"),
    "details": ("Details", "상세"), "no_timeline": ("Nothing happened yet.", "아직 기록이 없습니다."),
    "gone": ("no longer shown by {module} since the check of {date}",
             "{date} 확인부터 {module}에 나오지 않음"),
    "check": ("repeated check (watch {watch_id}), changes: {changes}",
              "다시 확인 (지켜보기 {watch_id}번), 달라진 것 {changes}개"),
    "imported": ("Imported", "가져온 케이스"),
    "imported_note": ("Taken over from an archive on {date}. Notes, findings marked confirmed or rejected, "
                      "and the audit log from before that are the sender's.",
                      "{date}에 케이스 파일에서 가져왔습니다. 그 전의 메모, 핵심 발견의 "
                      "확인·제외 표시, 감사 기록은 보낸 쪽의 것입니다."),
    "missing_evidence": ("Evidence files that were not in the archive: {n}",
                         "가져온 파일에 들어 있지 않던 근거 파일: {n}개"),
    "from_sender": ("from the sender of the archive", "보낸 쪽의 메모"),
    "role_registrar": ("registrar", "등록 기관"), "role_registrant": ("registrant", "등록자"),
    "role_abuse": ("abuse contact", "신고 연락처"),
    "generation": ("Generation", "보고서 정보"), "generated": ("Generated", "만든 때"),
}
LANGS = ("en", "ko")


def _details(t: dict[str, Any], lang: str) -> str:
    skip = {"ts", "kind"}
    first = []
    if "watch_id" in t:             # a run that repeats an earlier one, and what it was for
        skip |= {"watch_id", "changes"}
        first = [WORDS["check"][lang == "ko"].format(watch_id=t["watch_id"], changes=t.get("changes", "?"))]
    return "  ".join(first + [f"{k}={v}" for k, v in sorted(t.items()) if k not in skip and v])


def _env(fmt: str, lang: str) -> jinja2.Environment:
    loader = jinja2.PackageLoader("osint_os.core", "templates")
    if fmt == "html":
        env = jinja2.Environment(loader=loader, autoescape=True, undefined=jinja2.StrictUndefined)
    else:
        # Markdown: autoescape is meaningless; finalize code-spans every expression instead.
        env = jinja2.Environment(loader=loader, autoescape=False,  # nosec B701 - md_code finalize
                                 finalize=md_code, undefined=jinja2.StrictUndefined)
    env.filters["iso"] = lambda ts: MdSafe(iso(ts)) if fmt == "md" else iso(ts)
    env.filters["whole"] = lambda v: MdSafe(md_code(str(v), 100_000))      # the investigator's own notes
    env.filters["tojson_pretty"] = lambda v: json.dumps(v, ensure_ascii=False, indent=2, sort_keys=True)
    env.filters["details"] = lambda t: _details(t, lang)
    env.filters["truncate_str"] = lambda v, n=_MAX_CELL: (str(v)[:n] + "…") if len(str(v)) > n else str(v)
    return env


def _status_words(f: dict[str, Any], lang: str) -> str:
    own = SUBJECT_VERDICTS.get(f["status"]) if f["kind"] == "sanctions_candidate" else None
    return (own or WORDS[f["status"]])[lang == "ko"]


def report_data(case: Case, lang: str = "en") -> dict[str, Any]:
    ok, msg = case.verify_audit()
    # before the entities: it reads them all, too, and both at once would take twice the memory
    findings = [{**f, "text": describe(f, lang), "status_text": _status_words(f, lang)}
                for f in case.findings() if f["status"] != "rejected"]
    entities = case.entities(limit=1_000_000)
    by_type: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in entities:
        if isinstance(e["attrs"].get("path"), str):     # the real name of the file is needed in the case only
            e["attrs"]["path"] = mask_sensitive(e["attrs"]["path"])
        by_type[e["type"]].append(e)
    audit_rows = case.store.count("audit")
    s = case.settings
    return {
        "case": {"name": case.name, "title": s["title"], "description": s["description"],
                 "created": s["created"], "allow_external_llm": s["allow_external_llm"]},
        "scope": s["scope"],
        "findings": findings,
        "notes": case.store.notes(),
        "counts": {"entities": len(entities), "relations": case.store.count("relations"),
                   "evidence": case.store.count("evidence"), "runs": case.store.count("runs"),
                   "audit_entries": audit_rows},
        "entities_by_type": dict(sorted(by_type.items())),
        "relations": case.relations(),
        "gone": case.gone(),
        "imported": s["imported"],
        "evidence": case.evidence(),
        "timeline": case.timeline(),
        "audit": {"ok": ok, "message": msg, "entries": audit_rows},
        "generated": {"at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
                      "engine": f"osint-os {__version__}",
                      "note": "All collected values are untrusted data from third parties."},
    }


def render(case: Case, fmt: str, lang: str = "en") -> bytes:
    if fmt not in FORMATS:
        raise ValueError(f"unknown report format {fmt!r} (html|md|json)")
    if lang not in LANGS:
        raise ValueError(f"unknown report language {lang!r} (en|ko)")
    data = report_data(case, lang)
    if fmt == "md":
        for f in data["findings"]:
            f["status_text"] = MdSafe(f["status_text"])
    out = io.BytesIO()              # in pieces: the text as a whole would take several times the memory
    if fmt == "json":
        for piece in json.JSONEncoder(ensure_ascii=False, indent=2, sort_keys=True).iterencode(data):
            out.write(piece.encode("utf-8"))
        out.write(b"\n")
        return out.getvalue()
    ko, value = lang == "ko", md_code if fmt == "md" else str

    def fill(word: str, **kw: Any) -> str:
        """The template's own words around untrusted values."""
        text = WORDS[word][ko].format(**{k: value(v) for k, v in kw.items()})
        return MdSafe(text) if fmt == "md" else text

    def gone_text(id_: str) -> str:
        g = data["gone"].get(id_)
        return fill("gone", module=g["module"], date=iso(g["since"])) if g else MdSafe("")

    def role_text(r: dict[str, Any]) -> str:
        role = role_of(r["attrs"])
        return fill(f"role_{role}") if f"role_{role}" in WORDS else role

    tpl = _env(fmt, lang).get_template(f"report.{fmt}.j2")
    words = {k: MdSafe(v[lang == "ko"]) if fmt == "md" else v[lang == "ko"] for k, v in WORDS.items()}
    for piece in tpl.generate(**data, t=words, lang=lang, MdSafe=MdSafe, fill=fill, gone_text=gone_text,
                              role_text=role_text, date=iso):
        out.write(piece.encode("utf-8"))
    return out.getvalue()


def write_report(case: Case, fmt: str, out: Path | None, lang: str = "en") -> Path:
    body = render(case, fmt, lang)
    if out is None:
        stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
        out = case.path / "reports" / f"{case.name}-{stamp}.{FORMATS[fmt]}"
    out = Path(out)
    write_private(out, body)
    return out
