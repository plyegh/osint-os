"""Case reports (HTML, Markdown, JSON), contract G3: a report a person can hand to another person.

Order: title, author, date; summary; key findings, confirmed first; what could not be checked; notes; changes;
evidence; method; appendix A (all values) and B (run log) on request. JSON always holds everything.

Every collected string is untrusted:

* HTML: Jinja2 autoescape, self-contained (inline CSS, no JS, no external resources, strict CSP,
  no hyperlinks built from collected data).
* Markdown: every expression is rendered through ``finalize`` as an inline code span (with
  ``|`` escaped for tables), so collected text cannot create links, images, HTML or headings.
  Only template-authored strings marked with ``MdSafe`` bypass this, and the texts of the investigator, which
  ``md_prose`` escapes.

``mask``: the data goes through ``redact.Redactor`` as a whole before anything is made of it, so there is no
format and no place that could be forgotten.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import math
import re
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

import jinja2

from .. import __version__
from . import ai_summary
from ._report_modules import NOTES, REASONS, SECRETS
from .entities import ENTITY_TYPES
from .findings import SUBJECT_VERDICTS, describe, said_by_ai
from .fsutil import write_private
from .places import near_value
from .places import words as near_words
from .removal import removed_values
from .report_made import template
from .report_options import APPENDICES, MASKS, SECTIONS, merged
from .runtime import not_meant
from .store import CHECKED_HERE, FROM_SENDER, PARTS, from_sender
from .watch import role_of

if TYPE_CHECKING:
    from .case import Case
    from .module import Module

FORMATS = {"html": "html", "md": "md", "json": "json"}
_CTRL_RE = re.compile("[" + re.escape("".join(map(chr, [*range(0x20), 0x7F, 0x2028, 0x2029]))) + "]+")
_MAX_CELL = 500
_MAX_FACTS = 4000               # characters of the attributes of one item in appendix A
MAX_CHANGES = 500               # shown; all of them are in the JSON report
MASK_SECONDS = 300.0            # hiding takes longer: no report
MAX_ITEMS = 50                  # named beside one evidence file
MAX_INPUTS = 5                  # named in one line of "could not be checked"
# Findings that say what was not looked at: they are section 3, not 2.
GAPS = frozenset({"module_failed", "list_missing", "list_left_out"})
# A run was made for nothing here, but a finding (or a later run) says so better.
_SAID_BY_A_FINDING = frozenset({"list_missing", "list_damaged", "list_unsupported", "name_too_common"})
_HOME = re.compile(r"\bfile:/{1,3}(?:[^/\s]+/)*|"
                   r"(?<![\w.:/-])/(?:home|Users|root|media|mnt|tmp|run/media)/(?:[^/\s]+/)*")
_GENERATED = re.compile(r"case-[0-9]{8}-[0-9]+")
_PART = frozenset({"partial", "incomplete"})


class MdSafe(str):
    """A template-authored string that must not be code-spanned."""


def _zone(tz: str) -> dt.tzinfo:
    if tz == "UTC":
        return dt.UTC
    from zoneinfo import ZoneInfo
    return ZoneInfo(tz)


def iso(ts: Any, tz: str = "UTC") -> str:
    """With the name of the zone behind it."""
    try:
        text = dt.datetime.fromtimestamp(float(ts), _zone(tz)).strftime("%Y-%m-%d %H:%M:%S")
        return f"{text}Z" if tz == "UTC" else f"{text} {tz}"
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


_MD_LINK = re.compile(r"@|://|www\.", re.IGNORECASE)
# Marks that mean something in Markdown, at the places where they do: the text stays readable as it is.
_MD_MARK = re.compile(r"([\\`*_{}\[\]#!|~$^]|(?<=\])\(|^[-+=]|(?<=\w):(?=\S)|(?<=\d)[.)](?=\s|$))")


def _md_plain(text: str) -> str:
    return _MD_MARK.sub(r"\\\1", text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _md_line(line: str) -> str:
    out, last = "", 0
    for m in re.finditer(r"\S+", line):
        if _MD_LINK.search(m[0]):
            out += _md_plain(line[last:m.start()]) + md_code(m[0], 100_000)
            last = m.end()
    return out + _md_plain(line[last:])


def md_prose(text: Any) -> MdSafe:
    """Text of the investigator: readable, with its lines, and just as inert. Marks are escaped; what a
    viewer would turn into a link by itself becomes a code span."""
    lines = [_md_line(_CTRL_RE.sub(" ", line).strip()) for line in str(text).split("\n")]
    return MdSafe("\n".join(x + "  " if x and i + 1 < len(lines) and lines[i + 1] else x
                            for i, x in enumerate(lines)))


def _md_spans(parts: list[dict[str, str]]) -> str:
    out = ""
    for p in parts:
        (kind, text), = p.items()
        text = _CTRL_RE.sub(" ", text)
        out += md_code(text, 100_000) if kind == "url" else f"**{_md_line(text)}**" if kind == "bold" \
            else _md_line(text)
    return out.strip()


def md_blocks(parts: list[dict[str, Any]]) -> MdSafe:
    """The pieces of an AI's summary as a quotation: nothing in it can pass for a part of the report."""
    out: list[str] = []
    for n, b in enumerate(parts):
        if b["kind"] == "heading":
            out.append(f"{'#' * min(b['level'] + 3, 6)} {_md_spans(b['spans'])}")
        elif b["kind"] == "text":
            out += [f"{_md_spans(x)}  " for x in b["lines"][:-1]] + [_md_spans(b["lines"][-1])]
        elif b["kind"] == "list":
            out += [f"{'    ' * b['depth']}{f'{b["start"] + i}.' if b['ordered'] else '-'} {_md_spans(x)}"
                    for i, x in enumerate(b["items"])]
            if n + 1 < len(parts) and parts[n + 1]["kind"] == "list":
                continue                    # one inside the other
        else:
            rows = ["| " + " | ".join(map(_md_spans, r)) + " |" for r in (b["head"], *b["rows"])]
            out += [rows[0], "|" + "---|" * len(b["head"]), *rows[1:]]
        out.append("")
    return MdSafe("\n".join(f"> {x}" if x else ">" for x in out[:-1]))


# Headings and fixed words; the collected data itself is never translated.
WORDS: dict[str, tuple[str, str]] = {
    "report": ("OSINT report", "OSINT 조사 보고서"),
    "author": ("Author", "작성자"), "date": ("Date", "작성일"), "case": ("Case", "케이스"),
    "untrusted": ("Texts from the internet and from files are quoted as they were found. They are not "
                  "checked "
                  "statements of the author. Nothing in this report is a link.",
                  "인터넷과 파일에서 가져온 글은 찾은 그대로 옮긴 것이며, 작성자가 확인한 사실이 아닙니다. "
                  "이 보고서에는 링크가 없습니다."),
    "zone": ("Times are given in the time zone {zone}, unless another one is named.",
             "따로 적지 않은 시각은 모두 {zone} 시간대 기준입니다."),
    "masked": ("Parts of this report are hidden: {what}. Each is replaced by a word with a number such as "
               "{example}; the same number means the same one.",
               "이 보고서는 일부를 가렸습니다: {what}. 가린 자리에는 {example}처럼 번호를 적었고, "
               "같은 번호는 같은 대상입니다."),
    "masked_limits": ("Pictures and evidence files are not changed. Read the whole report before you pass it "
                      "on.",
                      "사진과 증거 파일은 가리지 않았습니다. 넘기기 전에 전체를 꼭 읽어 보십시오."),
    "limits_names": ("There may still be: names of people who are not in the case, a given name alone, "
                     "nicknames, names in another script, and names that are also ordinary words.",
                     "케이스에 인물로 추가하지 않은 사람의 이름, 성 없이 적은 이름, 별명, "
                     "다른 문자로 적은 이름, 흔한 낱말과 같은 이름은 남아 있을 수 있습니다."),
    "limits_phones": ("Phone numbers that are not in the case may still be there when they are written in an "
                      "unusual way.",
                      "케이스에 없는 전화번호는 흔하지 않은 형식으로 적혀 있으면 남아 있을 수 있습니다."),
    "not_masked": ("Not hidden, as chosen: {what}.", "가리지 않기로 한 것: {what}."),
    "mask_phones": ("phone numbers", "전화번호"), "mask_emails": ("e-mail addresses", "이메일 주소"),
    "mask_names": ("names added to the case as a person, username or account, and names found behind a word "
                   "like “Name:”",
                   "케이스에 인물이나 사용자명, 계정으로 추가한 이름과 ‘이름:’ 같은 말 뒤에서 찾은 이름"),
    "kind_names": ("names", "이름"),
    "name_hidden": ("(hidden)", "(가림)"),
    "summary": ("Summary and conclusion", "요약과 결론"),
    "no_summary": ("No summary was written.", "작성한 요약이 없습니다."),
    "about_case": ("About this case", "케이스 설명"),
    "findings": ("Key findings", "핵심 발견"),
    "confirmed_part": ("Confirmed by the investigator", "조사자가 확인한 것"),
    "open_part": ("Not confirmed", "확인되지 않은 것"),
    "open_note": ("Taken from the material automatically. Do not treat these as facts.",
                  "자료에서 자동으로 뽑은 내용입니다. 사실로 받아들이지 마십시오."),
    "none_confirmed": ("No finding is marked as confirmed.", "확인함으로 표시한 내용이 없습니다."),
    "to_check": ("To check", "확인할 것"), "info": ("Information", "정보"),
    "open": ("not verified", "미확인"), "confirmed": ("confirmed", "확인함"),
    "rejected": ("left out by the investigator", "조사자가 제외함"),
    "finding": ("Finding", "내용"), "status": ("Status", "상태"),
    "no_findings": ("No key findings.", "핵심 발견이 없습니다."),
    "unchecked": ("What could not be checked", "확인하지 못한 것"),
    "unchecked_note": ("Nothing is known about these. It does not mean that there is nothing.",
                       "아래 항목은 알 수 없는 상태입니다. 아무것도 없다는 뜻이 아닙니다."),
    "no_unchecked": ("No failed or skipped check is on record. That something was not found does not prove "
                     "that "
                     "it does not exist.",
                     "실패하거나 건너뛴 확인은 기록에 없습니다. 찾지 못했다는 것이 존재하지 않는다는 증거는 "
                     "아닙니다."),
    "check_name": ("Check", "확인 작업"), "reason": ("Reason", "이유"), "inputs": ("For", "대상"),
    "more": ("and {n} more", "외 {n}개"),
    "notes": ("Notes", "메모"),
    "by_ai": ("written by an AI, not checked by a person", "AI가 적음, 사람이 확인하지 않음"),
    "source_ai": ("written by an AI", "AI가 적음"),
    "ai_summary": ("Summary by an AI", "AI가 쓴 요약"),
    "ai_summary_note": ("Written by an AI, not checked by a person. These are its conclusions, not findings "
                        "of this report.",
                        "AI가 적었고 사람이 확인하지 않았습니다. 이 보고서가 확인한 사실이 아니라 AI가 내린 "
                        "결론입니다."),
    "no_notes": ("No notes.", "메모가 없습니다."),
    "changes": ("What changed", "달라진 것"),
    "changes_note": ("Seen by repeated checks of the same source.", "같은 출처를 다시 확인해서 알게 된 "
                                                                    "내용입니다."),
    "changes_cut": ("The newest {n} of {all} changes. All of them are in the JSON report.",
                    "달라진 것 {all}개 가운데 최근 {n}개입니다. 전체는 JSON 보고서에 있습니다."),
    "no_changes": ("No changes were noticed.", "달라진 것이 없습니다."),
    "not_watched": ("Nothing in this case was checked repeatedly.", "이 케이스에는 다시 확인하도록 정한 "
                                                                    "항목이 없습니다."),
    "about": ("About", "대상"), "change": ("Change", "달라진 내용"),
    "added": ("new", "새로 보임"), "removed": ("no longer shown", "더 이상 보이지 않음"),
    "changed": ("changed", "바뀜"),
    "evidence": ("Evidence", "증거"), "no_evidence": ("No evidence.", "증거가 없습니다."),
    "evidence_note": ("Copies of what the sources answered, kept in the case. The SHA-256 value shows "
                      "whether a "
                      "file is still the same.",
                      "출처가 보낸 내용을 그대로 저장한 파일입니다. SHA-256 값으로 파일이 바뀌지 않았는지 "
                      "확인할 "
                      "수 있습니다."),
    "file_missing": ("THE FILE IS MISSING", "파일이 없음"),
    "file_changed": ("THE FILE WAS CHANGED AFTER IT WAS SAVED", "저장한 뒤에 파일이 바뀜"),
    "evidence_bad": ("{n} of these files are missing or were changed. They prove nothing any more; each is "
                     "marked.",
                     "이 가운데 파일 {n}개가 없거나 바뀌었습니다. 해당 파일은 증거로 쓸 수 없으며, 목록에 "
                     "표시했습니다."),
    "number": ("No.", "번호"), "file": ("File", "파일"), "source": ("Source", "출처"),
    "files": ("Files examined", "조사한 파일"),
    "retrieved": ("Saved ({zone})", "저장한 때({zone})"), "size": ("Size", "크기"),
    "first_seen": ("Added ({zone})", "추가한 때({zone})"),
    "method": ("Method", "조사 방법"),
    "period": ("Period ({zone})", "조사 기간({zone})"), "runs": ("Runs", "조사 횟수"),
    "network": ("Network", "네트워크"),
    "net_direct": ("direct connection ({n})", "직접 연결({n}회)"),
    "net_tor": ("through Tor ({n})", "Tor 경유({n}회)"), "net_proxy": ("through a proxy ({n})",
                                                            "프록시 경유({n}회)"),
    "net_none": ("no network used ({n})", "네트워크를 쓰지 않음({n}회)"),
    "net_unknown": ("not recorded ({n})", "기록 없음({n}회)"),
    "engine": ("Software", "프로그램"), "llm": ("Outside AI services", "외부 AI 서비스"),
    "llm_yes": ("allowed for this case", "이 케이스에서 허용함"), "llm_no": ("not allowed", "허용하지 않음"),
    "audit": ("Audit log", "감사 기록"),
    "audit_ok": ("complete and unchanged ({n} entries)", "빠지거나 바뀐 것 없음({n}건)"),
    "audit_bad": ("DAMAGED: entries are missing or were changed", "손상됨: 빠지거나 바뀐 기록이 있음"),
    "scope": ("Targets that may be scanned", "스캔 허락 대상"),
    "no_scope": ("none (no scanning was allowed)", "없음(스캔을 허락하지 않음)"),
    "level": ("How it looks", "확인 방식"),
    "level_passive": ("asks other services, not the target", "대상이 아닌 다른 서비스에 물어봄"),
    "level_direct": ("opens the target like a visitor", "일반 방문자처럼 대상에 접속함"),
    "level_active": ("scans the target", "대상을 스캔함"), "level_local": ("on this computer only",
                                                            "이 컴퓨터 안에서만 봄"),
    "level_": ("not known", "알 수 없음"),
    "times": ("Used", "횟수"), "no_modules": ("No checks were run.", "실행한 확인 작업이 없습니다."),
    "values": ("Appendix A: all values", "부록 A: 모든 값"), "log": ("Appendix B: run log",
                                                            "부록 B: 실행 기록"),
    "value": ("Value", "값"),
    "no_entities": ("No items.", "항목이 없습니다."),
    "trust": ("Added by", "추가한 쪽"), "analyst": ("investigator", "조사자"), "untrusted_by": ("program",
                                                            "프로그램"),
    "sources": ("Sources", "출처"), "last_seen": ("Last seen ({zone})", "마지막 확인({zone})"),
    "attributes": ("Details", "세부 내용"),
    "cut": ("(shortened; the JSON report has all of it)", "(줄임, 전체는 JSON 보고서에 있음)"),
    "relations": ("Links between items", "항목 사이의 관계"), "no_relations": ("No links.",
                                                            "관계가 없습니다."),
    "from": ("From", "시작"), "to": ("To", "끝"), "kind": ("Link", "관계"),
    "time": ("Time ({zone})", "때({zone})"), "event": ("Event", "일"),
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
                         "가져온 파일에 들어 있지 않던 증거 파일: {n}개"),
    "from_sender": ("from the sender of the archive", "보낸 쪽의 메모"),
    "near": ("nearest town", "가까운 도시"),
    "sent": ("from the sender, not checked here", "보낸 쪽의 결과, 여기서 확인하지 않음"),
    "role_looks_alike": ("looks alike", "비슷해 보임"),
    "role_video_frame": ("picture from the video", "동영상 속 장면"),
    "role_registrar": ("registrar", "등록 기관"), "role_registrant": ("registrant", "등록자"),
    "role_business_number": ("names this business number", "이 사업자등록번호를 적어 둠"),
    "role_abuse": ("abuse contact", "신고 연락처"),
    "sure_both_ways": ("linked both ways", "서로 연결됨"),
    "sure_both_ways_note": ("Linked both ways: each side names the other. This is strong evidence that both "
                            "belong to the same person.",
                            "서로 연결됨: 양쪽이 서로를 가리킵니다. 같은 사람이라는 강한 근거입니다."),
    "sure_one_way": ("linked from one side only", "한쪽에서만 연결함"),
    "sure_one_way_note": ("Linked from one side only: the other side does not confirm it. It may be somebody "
                          "else.",
                          "한쪽에서만 연결함: 다른 쪽에서는 확인되지 않습니다. 다른 사람일 수 있습니다."),
}
CERTAINTY = ("both_ways", "one_way")        # of a relation; anything else in a case has no words
LANGS = ("en", "ko")
TYPES: dict[str, tuple[str, str]] = {
    "domain": ("domain", "도메인"), "ip": ("IP address", "IP 주소"), "netblock": ("network", "네트워크 대역"),
    "asn": ("network operator", "네트워크 운영자"), "url": ("web address", "웹 주소"), "email": ("e-mail",
                                                            "이메일"),
    "username": ("username", "사용자명"), "account": ("account", "계정"), "person": ("person", "사람"),
    "organization": ("organization", "기관·회사"), "phone": ("phone number", "전화번호"),
    "certificate": ("certificate", "인증서"), "technology": ("technology", "사용 기술"),
    "file": ("file", "파일"),
    "image": ("picture", "사진"), "geo": ("place", "위치"), "hash": ("file fingerprint", "파일 지문"),
    "crypto_address": ("crypto address", "암호화폐 주소"), "keyword": ("word", "검색어"),
    "aircraft": ("aircraft", "항공기"), "vessel": ("ship", "선박"),
}
WHY: dict[str, tuple[str, str]] = {     # why something was not checked, by the code of the contract
    "error": ("the check failed", "확인 작업이 실패함"),
    "offline": ("no connection to the source", "출처에 연결하지 못함"),
    "blocked": ("not allowed by the safety rules or by the source", "안전 규칙이나 출처가 허용하지 않음"),
    "rate_limited": ("the source allowed no more requests", "출처가 요청을 더 받지 않음"),
    "timeout": ("the source took too long", "출처가 제때 답하지 않음"),
    "needs_key": ("the source needs an access key", "출처를 쓰려면 접근 키가 필요함"),
    "not_installed": ("the program for it is not installed", "필요한 프로그램이 설치되지 않음"),
    "bad_input": ("the input could not be used", "입력을 쓸 수 없음"),
    "private_not_sent": ("an internal name or address is not sent to outside services",
                         "내부망 이름이나 주소는 외부에 보내지 않음"),
    "text_too_long": ("the text was too long", "글이 너무 김"),
    "not_a_name_there": ("a name like this cannot exist at that source, so it was not asked",
                         "그 출처에는 있을 수 없는 이름이라서 물어보지 않음"),
    "partial": ("only a part of the answer was kept", "답의 일부만 저장함"),
    "stopped": ("the run was stopped before its end", "조사가 끝나기 전에 멈춤"),
    "run_failed": ("the run ended with an error", "조사가 오류로 끝남"),
    "empty_answer": ("the source gave nothing, unlike before", "전과 달리 출처가 아무것도 주지 않음"),
}


# --------------------------------------------------------------------------- pieces of text
def _details(t: dict[str, Any], lang: str) -> str:
    skip = {"ts", "kind"}
    first = []
    if "watch_id" in t:             # a run that repeats an earlier one, and what it was for
        skip |= {"watch_id", "changes"}
        first = [WORDS["check"][lang == "ko"].format(watch_id=t["watch_id"], changes=t.get("changes", "?"))]
    return "  ".join(first + [f"{k}={v}" for k, v in sorted(t.items()) if k not in skip and v])


def _when(ts: Any, tz: str = "UTC") -> str:
    """For a column that names the zone in its head."""
    return iso(ts, tz)[:16]


def note_text(code: str, message: str, ko: bool) -> str:
    """What a module noted, in the language of the report. Only the English text is kept with a run: the
    values in it are found again with its template (modules/media/_notes.py)."""
    if not ko or code not in NOTES:
        return message
    english, korean = NOTES[code]
    names = re.findall(r"\{(\w+)\}", english)
    m = re.fullmatch("(.*?)".join(map(re.escape, re.split(r"\{\w+\}", english))), message, re.DOTALL)
    words = {en: own for en, own in (*SECRETS.values(), *REASONS.values())}
    values = {k: words.get(v, v) for k, v in zip(names, m.groups(), strict=True)} if m else {}
    return re.sub(r"\{(\w+)\}", lambda x: values.get(x[1], "…"), korean)


def _without_paths(case: Case, runs: list[dict[str, Any]]) -> Callable[[Any], Any]:
    """For what a report takes from the run log: the name of a file stays, where it lies on this computer does
    not. The folder often has the name of a person."""
    given = [Path(r["input"]).parent for r in runs if r["input"].startswith("/")]
    roots = sorted({f"{p}/" for p in (case.path / "files", case.path, case.path.parent, Path.home(), *given)
                    if len(p.parts) > 1}, key=len, reverse=True)
    known = re.compile(rf"(?<![\w.:/-])(?:{'|'.join(map(re.escape, roots))})") if roots else _HOME

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return _HOME.sub("", known.sub("", v)) if "/" in v else v
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v
    return clean


def _input_name(text: str, entity_id: str | None) -> str:
    """What a run was about: of a file its name, however it was given."""
    type_, _, value = (entity_id or "").partition(":")
    if type_ in ("file", "image") or text == entity_id:
        return value
    return text.rstrip("/").rpartition("/")[2] if text.startswith(("/", "./", "../", "~/", "file:")) \
        and not text.startswith("///") else text


def _size(n: Any) -> str:
    n = float(n) if isinstance(n, int | float) else 0.0
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" or n >= 10 else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def _thing(id_: str, lang: str) -> str:
    """"domain:example.com" as "domain example.com"; a relation ("a -kind-> b") as its two ends."""
    if m := re.fullmatch(r"(.+) -(\w+)-> (.+)", id_, re.DOTALL):
        return f"{_thing(m[1], lang)} → {_thing(m[3], lang)} ({m[2].replace('_', ' ')})"
    type_, _, value = id_.partition(":")
    return f"{TYPES[type_][lang == 'ko']} {value}" if type_ in TYPES and value else id_


def _short(v: Any, limit: int = 300) -> str:
    s = v if isinstance(v, str) else "" if v is None else json.dumps(v, ensure_ascii=False, sort_keys=True)
    return s if len(s) <= limit else s[:limit] + "…"


def facts(attrs: Any, numbers: Mapping[str, int], limit: int = _MAX_FACTS) -> list[tuple[str, str]]:
    """Nested attributes as (name, text) lines instead of JSON; ``("", "")`` at the end: shortened."""
    out: list[tuple[str, str]] = []
    left = limit

    def flat(v: Any) -> bool:
        return not isinstance(v, dict | list)

    def text(v: Any) -> str:
        if isinstance(v, str) and v in numbers:
            return f"E{numbers[v]}"
        if isinstance(v, dict):
            return "; ".join(f"{k}: {text(x)}" for k, x in v.items() if x not in (None, "", [], {}))
        if isinstance(v, list):
            return ", ".join(map(text, v))
        return v if isinstance(v, str) else json.dumps(v)

    def walk(name: str, v: Any) -> Iterator[tuple[str, str]]:
        if v in (None, "", [], {}):
            return
        if isinstance(v, dict):
            for k, x in v.items():
                yield from walk(f"{name} · {k}" if name else str(k), x)
        elif isinstance(v, list) and not all(map(flat, v)):
            for n, x in enumerate(v, 1):
                yield f"{name} {n}", text(x)
        else:
            yield name, text(v)

    for name, value in walk("", attrs):
        if left <= 0:
            out.append(("", ""))
            break
        out.append((_short(name, 200), _short(value, max(80, min(left, 2000)))))
        left -= len(name) + len(value)
    return out


def _unmarked(v: Any) -> Any:
    if isinstance(v, list):
        return [_unmarked(x) for x in v]
    return {k: x for k, x in v.items() if k != CHECKED_HERE} if isinstance(v, dict) else v


def e_numbers(shas: Iterable[str], numbers: Mapping[str, int]) -> str:
    """"E1-E3, E7" for the evidence of a finding."""
    runs: list[list[int]] = []
    for n in sorted({numbers[s] for s in shas if s in numbers}):
        if runs and n == runs[-1][1] + 1:
            runs[-1][1] = n
        else:
            runs.append([n, n])
    shown = [f"E{a}" if a == b else f"E{a}, E{b}" if b == a + 1 else f"E{a}–E{b}" for a, b in runs[:12]]
    return ", ".join(shown) + (f" (+{len(runs) - 12})" if len(runs) > 12 else "")


def _env(fmt: str, lang: str, tz: str = "UTC") -> jinja2.Environment:
    loader = jinja2.PackageLoader("osint_os.core", "templates")
    if fmt == "html":
        env = jinja2.Environment(loader=loader, autoescape=True, undefined=jinja2.StrictUndefined,
                                 trim_blocks=True, lstrip_blocks=True)
    else:
        # Markdown: autoescape is meaningless; finalize code-spans every expression instead.
        env = jinja2.Environment(loader=loader, autoescape=False,  # nosec B701 - md_code finalize
                                 finalize=md_code, undefined=jinja2.StrictUndefined,
                                 trim_blocks=True, lstrip_blocks=True)
    ours = MdSafe if fmt == "md" else str       # made of numbers and our own words only
    env.filters["iso"] = lambda ts: ours(iso(ts, tz))
    env.filters["when"] = lambda ts: ours(_when(ts, tz))
    env.filters["size"] = lambda n: ours(_size(n))
    env.filters["ours"] = ours
    env.filters["prose"] = md_prose if fmt == "md" else str
    env.filters["blocks"] = lambda s: md_blocks(ai_summary.blocks(s)) if fmt == "md" else ai_summary.blocks(s)
    env.filters["short"] = _short
    env.filters["thing"] = lambda i: _thing(str(i), lang)
    env.filters["details"] = lambda t: _details(t, lang)
    return env


def _status_words(f: dict[str, Any], lang: str) -> str:
    own = SUBJECT_VERDICTS.get(f["status"]) if f["kind"] == "sanctions_candidate" else None
    return (own or WORDS[f["status"]])[lang == "ko"]


def _certainty(r: dict[str, Any]) -> str:
    """How sure a relation between two profiles is, or "" (the value comes from the case)."""
    value = r["attrs"].get("certainty")
    return value if isinstance(value, str) and value in CERTAINTY else ""


def _certainty_text(r: dict[str, Any], imported: Any, ko: bool) -> str:
    """In words; of an imported case also that nobody has checked it here since."""
    if not (value := _certainty(r)):
        return ""
    theirs = bool(imported) and not r["ts"] > imported["at"]
    return WORDS[f"sure_{value}"][ko] + (f" ({WORDS['sent'][ko]})" if theirs else "")


# --------------------------------------------------------------------------- data
def _unchecked(findings: list[dict[str, Any]], runs: list[dict[str, Any]],
               watches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What nobody knows the answer to: ``{module, code, message, inputs, left_out}``, one row per reason. A
    check that was skipped once and has worked since is not among them. ``left_out``: a failure that the
    investigator has rejected."""
    rows: dict[tuple[str, str, str, bool], dict[str, None]] = defaultdict(dict)
    for f in findings:
        if f["kind"] == "module_failed":
            p = f["params"]
            own = p["code"] in WHY and p["code"] != "error"
            rows[p["module"], p["code"], "" if own else p["message"], f["status"] == "rejected"][
                p["input"]] = None
    last: dict[tuple[str, str], tuple[str, str, list[str]]] = {}
    stopped: dict[str, tuple[str, str, str]] = {}
    for r in runs:
        if not r["entity_id"] and not r["input"]:
            continue                    # its item was removed from the case
        about = r["entity_id"] or r["input"]
        name = _input_name(r["input"], r["entity_id"])
        stopped.pop(about, None)
        if r["status"] in ("cancelled", "interrupted"):
            stopped[about] = name, "stopped", ""
        elif r["status"] == "error":
            stopped[about] = name, "run_failed", str(r["stats"].get("reason") or "")
        for x in r["results"]:
            notes = [n for n in x.get("notes") or [] if isinstance(n, dict)]
            codes = [str(n.get("code") or "") for n in notes]
            code = str(x.get("code") or next(filter(None, codes), ""))
            if x.get("outcome") == "not_checked" and not_meant({code, *codes}, r["input"] or name):
                why = []
            elif x.get("outcome") == "not_checked" and not {code, *codes} & _SAID_BY_A_FINDING:
                why = [code or "error"]
            elif x.get("outcome") != "failed" and _PART & set(codes):
                why = ["partial"]
            else:
                why = []
            message = str(next((n["message"] for n in sorted(notes, key=lambda n: n.get("code") != code)
                                if n.get("message")), ""))
            last[about, str(x.get("module", ""))] = (name, message, why)
    for (_, module), (text, message, why) in last.items():
        for code in why:
            rows[module, code, "" if code in WHY and code != "error" else message, False][text] = None
    for text, code, message in stopped.values():
        rows["", code, message, False][text] = None
    for w in watches:
        for x in w["not_checked"]:
            known = x["code"] in WHY and x["code"] != "error"
            rows[x["module"], x["code"], "" if known else x["message"], False][
                w["entity_id"].partition(":")[2]] = None
    return [{"module": m, "code": c, "message": msg, "inputs": list(inputs), "left_out": left_out}
            for (m, c, msg, left_out), inputs in rows.items()]


def _rank(f: dict[str, Any]) -> int:
    """A file that was changed after it was signed comes first, then whom it is about,
    then the rest in the order of the findings."""
    p = f["params"]
    return 0 if f["kind"] == "signature_altered" else \
        1 if f["kind"] == "document_field" and p.get("group") == "person" else \
        2 if f["kind"] == "contacts" and p.get("type") == "person" else 3


def _said_twice(rows: list[dict[str, Any]]) -> set[str]:
    """Ids of the contacts and dates that a labelled field of a document shows already, with its label:
    "연락처: 010-…" says more than "Found: 1 phone number"."""
    def digits(text: str) -> str:
        return re.sub(r"\D", "", text).lstrip("0")

    def there(w: str, text: str) -> bool:
        """As a value of its own: "kim@a.org" is not in "jkim@a.org", "1월 2일" not in "11월 2일"."""
        part = r"[^\W가-힣]"
        return re.search(rf"(?<!{part})(?<![@.+%\-]){re.escape(w)}(?!{part}|[@\-]|\.{part})", text,
                         re.IGNORECASE) is not None

    def number(w: str, d: str) -> bool:
        a, b = sorted((digits(w), d), key=len)
        return len(a) > 6 and b.endswith(a) and len(b) - len(a) <= 3       # with its calling code or without

    fields = [(str(f["params"].get("value", "")), str(f["params"].get("file", "")), f["status"])
              for f in rows if f["kind"] == "document_field"]
    out = set()
    for f in rows:
        p = f["params"]
        if f["kind"] == "contacts" and p.get("count") == len(p.get("values") or ()):
            wanted = [(str(v), p.get("type") == "phone") for v in p["values"]]
        elif f["kind"] == "date":
            wanted = [(str(p.get("date", "")), False)]
        else:
            continue
        shown = [(v, digits(v)) for v, file, status in fields
                 if (status == f["status"] or f["status"] == "open") and file in (p.get("file", file), "")]
        if wanted and all(any(there(w, v) or phone and number(w, d) for v, d in shown)
                          for w, phone in wanted if w):
            out.add(f["id"])
    return out


def _facts(cls: type[Module]) -> tuple[str, str, str]:
    """(level, title, Korean title); the level is ``local`` for a check that works on this computer only."""
    from .registry import local_only
    return "local" if local_only(cls) else cls.level, cls.title, cls.title_ko


def module_facts(case: Case, name: str) -> tuple[str, str, str] | None:
    """``_facts`` of a module, None for one that this version does not have. Loading all modules takes longer
    than the report, so those of our own are written down (report_made.py)."""
    if case.registry is None:
        from ._report_modules import FACTS
        if name in FACTS:
            return FACTS[name]
    from .registry import default_registry
    cls = (case.registry if case.registry is not None else default_registry()).get(name)
    return None if cls is None else _facts(cls)


def _method(case: Case, runs: list[dict[str, Any]]) -> dict[str, Any]:
    used: Counter[str] = Counter()
    for r in runs:
        used.update({str(x.get("module", "")) for x in r["results"] if x.get("outcome") != "not_checked"}
                    if r["results"] else set(r["modules"]))

    def offline(r: dict[str, Any]) -> bool:
        ran = [str(x.get("module", "")) for x in r["results"] if x.get("outcome") != "not_checked"] \
            if r["results"] else r["modules"]
        return bool(r["results"] or ran) and all(known.get(name, ("",))[0] == "local" for name in ran)

    known = {name: module_facts(case, name) or ("", "", "") for name in used}
    modules = []
    for name, n in sorted(used.items()):
        level, title, title_ko = known[name]
        modules.append({"module": name, "runs": n, "level": level, "title": title, "title_ko": title_ko})
    # a run of local checks only did not use the network, however it could have reached it
    nets = {str(p.get("run_id")): p.get("net") for p in (
        json.loads(r[0]) for r in case.store._q("SELECT params_json FROM audit WHERE action = 'run.start'"))
        if p.get("net") in ("direct", "tor", "proxy")}      # 0.8.0 has taken over cases with anything there
    network = Counter("none" if offline(r) else nets.get(r["id"]) or "unknown" for r in runs)
    ends = [r["finished"] or r["started"] for r in runs]
    return {"runs": len(runs), "first": min((r["started"] for r in runs), default=None),
            "last": max(ends, default=None), "network": {k: n for k, n in sorted(network.items()) if n},
            "modules": modules, "engine": f"osint-os {__version__}"}


def report_data(case: Case, lang: str = "en", options: Mapping[str, Any] | None = None, *,
                everything: bool = True) -> dict[str, Any]:
    """``everything`` (JSON): all parts. Else only those that ``options`` asks for are read."""
    opts = merged(case.store, options)
    parts = frozenset(SECTIONS + APPENDICES if everything else (*opts["sections"], *opts["appendix"]))
    ok, msg = case.verify_audit()
    # before the entities: it reads them all, too, and both at once would take twice the memory
    findings = case.findings() if parts & {"findings", "unchecked"} else []
    # a failure that the investigator has rejected is no finding, but nobody knows the answer: it is named
    rejected = [f for f in findings if f["status"] == "rejected" and f["kind"] in GAPS]
    findings = [f for f in findings if f["status"] != "rejected"]
    findings.sort(key=lambda f: (f["status"] != "confirmed", _rank(f)))
    clean = _without_paths(case, case.store.runs())
    for f in (*findings, *rejected):
        if f["kind"] == "module_failed":
            f["params"] = clean(f["params"])
    s = case.settings
    data: dict[str, Any] = {
        "report": {**opts, "title": opts["title"] or s["title"] or case.name,
                   "date": dt.datetime.now(_zone(opts["tz"])).strftime("%Y-%m-%d")},
        "case": {"name": case.name, "title": s["title"], "description": s["description"],
                 "description_by": s["description_by"],
                 "created": s["created"], "allow_external_llm": s["allow_external_llm"]},
        "scope": s["scope"],
        "findings": findings,
        "counts": {t: case.store.count(t) for t in ("entities", "relations", "evidence", "runs")},
        "imported": s["imported"],
        "audit": {"ok": ok, "message": msg, "entries": case.store.count("audit")},
        "generated": {"at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
                      "engine": f"osint-os {__version__}",
                      "note": "All collected values are untrusted data from third parties."},
    }
    data["counts"]["audit_entries"] = data["audit"]["entries"]
    if s["description_by"]:             # belongs to what an AI wrote: without the notes it is out, too
        data["case"] |= {"description_by_ai": True} | ({} if "notes" in parts else {"description": ""})
    if parts & {"unchecked", "method"}:
        runs = case.store.runs()
        data["unchecked"] = clean(_unchecked([*findings, *rejected], runs, case.watches()))
        data["left_out"] = [f for f in rejected if f["kind"] != "module_failed"]
        for u in data["unchecked"]:
            u["message"] = note_text(u["code"], u["message"], lang == "ko")
        data["method"] = _method(case, runs)
        del runs
    if "notes" in parts:
        data["notes"] = [said_by_ai(n, lang == "ko") for n in case.store.notes()]
        summary = case.ai_summary()
        data["ai_summary"] = summary and {**summary, "by_ai": True}
    if "changes" in parts:
        data["watched"] = len(case.watches())
        data["counts"]["changes"] = case.store.count("changes")
        data["changes"] = case.changes(limit=1_000_000 if everything else MAX_CHANGES)
    if parts & {"evidence", "findings",
                "values"}:      # the numbers never change: evidence is only ever added
        data["evidence"] = [{"number": f"E{n}", **e} for n, e in enumerate(case.evidence(), 1)]
        if any(len(e["entity_ids"]) > 1 for e in data["evidence"]):
            added = case.store.first_seen()
            for e in data["evidence"]:
                e["entity_ids"].sort(key=lambda i: (added.get(i, math.inf), i))
    if "evidence" in parts:
        data["files"] = [{"name": e["value"], "sha256": e["attrs"]["sha256"], "size": e["attrs"].get("size"),
                          "first_seen": e["first_seen"]}
                         for t in ("file", "image") for e in case.entities(type=t, limit=1_000_000)
                         if isinstance(e["attrs"].get("sha256"), str)]
    if "log" in parts:
        inputs = {r["id"]: r["entity_id"] for r in case.store.runs()}
        data["timeline"] = [clean(t | {"input": _input_name(t["input"], inputs.get(t["run_id"]))}
                                  if t["kind"] == "run" else t) for t in case.timeline()]
    if "values" in parts:
        by_type: dict[str, list[dict[str, Any]]] = {}
        for e in case.entities(limit=1_000_000):        # sorted by type
            if e["type"] in ("file", "image"):
                e["attrs"].pop("path", None)        # a place on this computer, as in the exports
            elif e["type"] == "geo" and (town := near_value(e["value"])):
                key = WORDS["near"][lang == "ko"]
                e["attrs"] = {key: f"{near_words(town, ko=lang == 'ko')} (GeoNames, CC BY 4.0)"} | {
                    k: v for k, v in e["attrs"].items() if k != key}
            by_type.setdefault(e["type"], []).append(e)
        data["entities_by_type"] = by_type
        data["relations"] = case.relations()
        data["gone"] = case.gone()
    states = [case.files.state(e["sha256"]) for e in data["evidence"]] if "evidence" in parts else []
    who = ai_summary.program(s["actor"]) if (s := data.get("ai_summary")) else ""
    if opts["mask"]:
        data = _hide(case, data, opts["mask"], lang)
    data["report"]["tz"] = opts["tz"]       # our words stay
    if s := data.get("ai_summary"):
        s["program"] = who or s["actor"].removeprefix("imported:")
    for r in data.get("relations", ()):
        if words := _certainty_text(r, data["imported"], lang == "ko"):
            r["certainty_text"] = words
    for e, state in zip(data.get("evidence", ()), states, strict=False):
        e["state"] = state
    for f in (*data["findings"], *data.get("left_out", ())):    # after the hiding: our words stay
        p = f["params"]
        words = {**p, "type": TYPES[p["type"]][lang == "ko"]} if p.get("type") in TYPES else p
        f["text"], f["status_text"] = describe({**f, "params": words}, lang), _status_words(f, lang)
    return data


def _more_names(case: Case, data: dict[str, Any]) -> list[tuple[str, str]]:
    """(type, value) of the names that are no person or username item: accounts, and what stands behind a word
    like "Name:" in the texts of the case."""
    from .redact import MaskTimeout, labelled_names, names_in, names_of
    until = time.monotonic() + MASK_SECONDS / 2
    out: dict[tuple[str, str], None] = {}
    texts = [data["report"]["title"], data["report"]["summary"], data["case"]["title"],
             data["case"]["description"], *(str(n["text"]) for n in case.store.notes()),
             *((s["text"], ai_summary.plain(s["text"]), *s["sources"]) if (s := case.ai_summary()) else ())]
    for text in texts:
        out |= dict.fromkeys(labelled_names(text))
    accounts: dict[tuple[str, str], None] = {}
    for type_ in sorted(ENTITY_TYPES):
        loaded = data["entities_by_type"].get(type_, []) if "entities_by_type" in data else None
        for e in case.entities(type=type_, limit=1_000_000) if loaded is None else loaded:
            if time.monotonic() > until:
                raise MaskTimeout("looking for names in the case took too long, so no file was written")
            a = e["attrs"]
            if type_ == "account":
                accounts["account", e["value"]] = None
                for v in (a.get(k) for k in ("username", "account_id", "handle")):
                    if isinstance(v, str | int) and not isinstance(v, bool) and str(v).strip():
                        out["username", str(v)] = None
                if isinstance(shown := a.get("display_name"), str) and shown.strip() and not names_in(shown):
                    out["username", shown] = None       # a nickname
            elif type_ == "keyword":
                out |= dict.fromkeys(labelled_names(e["value"]))
            out |= dict.fromkeys(names_of(a))
    return [*out, *accounts]            # the accounts last: most have a username that is known by then


def _hide(case: Case, data: dict[str, Any], mask: list[str], lang: str) -> dict[str, Any]:
    """Every text of ``data``, keys included. The ids of relations and findings are hashes of the values:
    whoever guesses a phone number could check the guess, so they become plain numbers."""
    from .redact import Redactor
    if "names" in mask and not _GENERATED.fullmatch(case.name):
        # the folder of a case is often called after the person, in another script than the item
        data["case"]["name"] = WORDS["name_hidden"][lang == "ko"]
        if data["report"]["title"] == case.name:
            data["report"]["title"] = WORDS["report"][lang == "ko"]
    began = time.monotonic()
    types = ("phone", "email", "person", "username")
    known = case.store.known_values(types)
    # a removed item can still be named in the texts of others; the old order keeps its numbers
    known = list(dict.fromkeys([*known, *removed_values(case.store, (*types, "account"))]))
    if "names" in mask:
        known += _more_names(case, data)
    red = Redactor(known, mask, lang, MASK_SECONDS - (time.monotonic() - began))
    ids = {r["id"]: f"relation-{n}" for n, r in enumerate(data.get("relations", ()), 1)}
    for r in data.get("relations", ()):
        r["id"] = ids[r["id"]]
    for n, f in enumerate((*data["findings"], *data.get("left_out", ())), 1):
        f["id"] = f"finding-{n}"
    if "gone" in data:
        data["gone"] = {ids.get(k, k): v for k, v in data["gone"].items()}
    for key in list(data):              # in the order of the report: its first name is [name 1]
        if key == "ai_summary" and (s := data[key]):    # shown without its marks: they can cut a name in two
            s["text"] = ai_summary.hidden(s["text"], red.text)
            s["sources"] = [ai_summary.hidden(x, red.text) for x in s["sources"]]
        data[key] = red.tree(data.pop(key), key)
    return data


# --------------------------------------------------------------------------- output
def render(case: Case, fmt: str, lang: str = "en", options: Mapping[str, Any] | None = None) -> bytes:
    if fmt not in FORMATS:
        raise ValueError(f"unknown report format {fmt!r} (html|md|json)")
    if lang not in LANGS:
        raise ValueError(f"unknown report language {lang!r} (en|ko)")
    data = report_data(case, lang, options, everything=fmt == "json")
    out = io.BytesIO()              # in pieces: the text as a whole would take several times the memory
    if fmt == "json":
        for piece in json.JSONEncoder(ensure_ascii=False, indent=2, sort_keys=True).iterencode(data):
            out.write(piece.encode("utf-8"))
        out.write(b"\n")
        return out.getvalue()
    ko, md, zone = lang == "ko", fmt == "md", data["report"]["tz"]
    value = md_code if md else str

    def ours(text: str) -> str:
        return MdSafe(text) if md else text

    def fill(word: str, **kw: Any) -> str:
        """The template's own words around untrusted values."""
        return ours(WORDS[word][ko].format(**{k: value(v) for k, v in kw.items()}))

    def gone_text(id_: str) -> str:
        g = data["gone"].get(id_)
        return fill("gone", module=g["module"], date=iso(g["since"], zone)) if g else MdSafe("")

    def role_text(role: str) -> str:
        return fill(f"role_{role}") if f"role_{role}" in WORDS else role

    def why(row: dict[str, Any]) -> str:
        return ours(WHY[row["code"]][ko]) if row["code"] in WHY else ""

    def shown_facts(attrs: dict[str, Any]) -> list[tuple[str, str]]:
        """What came with an imported case, and was not checked here, is said once and by name."""
        theirs = sorted(from_sender(attrs))
        own = {k: v for k, v in attrs.items() if k not in (FROM_SENDER, CHECKED_HERE)}
        own |= {k: _unmarked(own[k]) for k in PARTS if k in own}
        return ([(WORDS["sent"][ko], ", ".join(theirs))] if theirs else []) + facts(own, numbers)

    known = {m["module"]: m["title_ko"] if ko and m["title_ko"] else m["title"]
             for m in data.get("method", {}).get("modules", ())}

    def title(name: str) -> str:
        """The name of a check for people."""
        own = known.get(name) or _module_title(case, name, ko)
        return ours(own) if own else name

    numbers = {e["sha256"]: n for n, e in enumerate(data.get("evidence", ()), 1)}
    double = _said_twice(data["findings"])
    shown = [f for f in data["findings"] if f["kind"] not in GAPS and f["id"] not in double]
    confirmed = [f for f in shown if f["status"] == "confirmed"]
    opened = [f for f in shown if f["status"] != "confirmed"]
    left_out = data.pop("left_out", [])
    gaps = [f for f in data["findings"] if f["kind"] in GAPS - {"module_failed"}] + left_out
    if md:
        for f in (*data["findings"], *left_out):
            f["status_text"] = MdSafe(f["status_text"])
    t = {k: ours(v[ko].replace("{zone}", zone)) for k, v in WORDS.items()}
    label = "[" + {"phones": ("phone", "전화"), "emails": ("e-mail", "이메일"), "names": ("name", "이름")}[
        (data["report"]["mask"] or ["names"])[0]][ko] + " 1]"
    hidden = ", ".join(WORDS[f"mask_{m}"][ko] for m in data["report"]["mask"])
    mask = data["report"]["mask"]
    limits = " ".join(WORDS[w][ko] for w in ("masked_limits", *(
        f"limits_{m}" for m in ("names", "phones") if m in mask)))
    if left := [WORDS["kind_names" if m == "names" else f"mask_{m}"][ko] for m in MASKS if m not in mask]:
        limits += " " + WORDS["not_masked"][ko].format(what=", ".join(left))
    for items in data.get("entities_by_type", {}).values():
        for e in items:
            e["sources"] = [WORDS["source_ai"][ko] if s == "ai" else s for s in e["sources"]]
    tpl = template(_env(fmt, lang, zone), fmt)
    for piece in tpl.generate(
            **data, t=t, lang=lang, fill=fill, gone_text=gone_text, role_text=role_text, role_of=role_of,
            why=why, title=title, confirmed=confirmed, opened=opened, gaps=gaps, max_inputs=MAX_INPUTS,
            cited=lambda shas: ours(e_numbers(shas, numbers)), facts=shown_facts, max_items=MAX_ITEMS,
            sure=lambda r: ours(r.get("certainty_text", "")),
            sure_notes=[t[f"sure_{c}_note"] for c in CERTAINTY
                        if any(_certainty(r) == c for r in data.get("relations", ()))],
            type_name=lambda x: ours(TYPES[x][ko]) if x in TYPES else x,
            about=lambda ids: [i for i in ids if i.startswith(("file:", "image:"))] or ids,
            bad_files=sum(e.get("state", "ok") != "ok" for e in data.get("evidence", ())), zone=ours(zone),
            masked=ours(WORDS["masked"][ko].format(what=hidden, example=label)), limits=ours(limits)):
        out.write(piece.encode("utf-8"))
    return out.getvalue()


def _module_title(case: Case, name: str, ko: bool) -> str:
    _, own, own_ko = module_facts(case, name) or ("", "", "")
    return (own_ko if ko else "") or own


def write_report(case: Case, fmt: str, out: Path | None, lang: str = "en",
                 options: Mapping[str, Any] | None = None) -> tuple[Path, dict[str, Any]]:
    """(path, what the audit log says about it)"""
    opts = merged(case.store, options)
    body = render(case, fmt, lang, opts)
    if out is None:
        stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
        # the folder of a case is often called after the person
        out = case.path / "reports" / f"{'report' if opts['mask'] else case.name}-{stamp}.{FORMATS[fmt]}"
    out = Path(out)
    write_private(out, body, within=case.path)
    return out, {"lang": lang, "sha256": hashlib.sha256(body).hexdigest(),
                 **{k: opts[k] for k in ("sections", "appendix", "mask", "tz")}}
