from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest

from osint_os.core.case import Case
from osint_os.core.entities import Entity, Evidence, Relation
from osint_os.core.report import md_code, md_prose, render

ALL = {"appendix": ["values", "log"]}
EVIL = ('<script>alert(1)</script>[click](javascript:alert(2)) ![x](http://evil.test/p.png) '
        '<img src=x onerror=alert(3)> | `tick` ``two``\n# heading')


@pytest.fixture
def case(tmp_path: Path, cfg) -> Case:
    c = Case.create(tmp_path / "cases", "rep", description=EVIL, scope=["example.com"], config=cfg)
    s = c.store
    k = Entity("keyword", EVIL, attrs={"note": EVIL, "list": [EVIL]}, sources=["mod<b>"])
    d = Entity("domain", "example.com")
    s.upsert_entity(k)
    s.upsert_entity(d)
    s.upsert_relation(Relation(d.id, k.id, "mentions", source=EVIL))
    sha, size = c.files.put(b"<html><script>x</script></html>")
    s.add_evidence(Evidence(sha256=sha, module="m", url="https://evil.test/<script>", size=size,
                            content_type="text/html\"><script>", entity_ids=[k.id]))
    yield c
    c.close()


def test_html_escapes_everything(case: Case) -> None:
    case.save_report_draft({"author": EVIL[:100], "summary": EVIL, "title": EVIL[:100], **ALL})
    case.add_note("domain:example.com", EVIL, "cli")
    html = case.report("html").read_text()
    assert "<script" not in html.lower()
    assert "<img" not in html.lower()
    assert "&lt;script&gt;" in html
    assert "<a " not in html and "href" not in html
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    assert re.search(r"<link|<iframe|<object|src=\"http", html) is None
    assert "complete and unchanged" in html


@pytest.mark.parametrize("lang, name", [("en", "written by an AI"), ("ko", "AI가 적음")])
def test_what_an_ai_typed_in_names_its_source(case: Case, lang: str, name: str) -> None:
    case.store.upsert_entity(Entity("domain", "from-ai.example", sources=["ai", "ai.other"]))
    for fmt in ("html", "md"):
        row = next(x for x in render(case, fmt, lang, ALL).decode().splitlines() if "from-ai.example" in x)
        assert name in row and "ai.other" in row
    data = json.loads(render(case, "json", lang, ALL))
    assert [e["sources"] for e in data["entities_by_type"]["domain"] if e["value"] == "from-ai.example"] == [
        ["ai", "ai.other"]]


def _outside_code_spans(md: str) -> str:
    return re.sub(r"(`+) .*? \1", "", md)


def test_markdown_neutralises_injection(case: Case) -> None:
    case.save_report_draft({"author": EVIL[:100], "summary": EVIL, "title": EVIL[:100], **ALL})
    case.add_note("domain:example.com", EVIL + " www.evil.test a@evil.test\n\n    code\n1. x\n- y\n===",
                  "cli")
    md = case.report("md").read_text()
    rest = _outside_code_spans(md)
    for bad in ("<", "](", "![", "javascript:", "evil.test", "\n1. x", "\n- y", "\n===", "\n    code"):
        assert bad not in rest, bad
    # untrusted multi-line value cannot start a heading
    assert "\n# heading" not in md
    # table structure intact: untrusted pipes are escaped
    row = next(line for line in md.splitlines() if line.startswith("| `") and "alert(1)" in line
               and "program" in line)
    assert len(re.findall(r"(?<!\\)\|", row)) == 6     # 5 cells -> 6 unescaped pipes


def test_md_code_unit() -> None:
    assert md_code("a`b") == "`` a`b ``"
    assert md_code("x``y") == "``` x``y ```"
    assert md_code("a|b") == "` a\\|b `"
    assert md_code("line1\nline2\x1b[31m") == "` line1 line2 [31m `"
    assert md_code(3) == "3" and md_code(None) == "" and md_code("") == ""


def test_json_report(case: Case, tmp_path: Path) -> None:
    out = case.report("json", out=tmp_path / "r.json")
    data = json.loads(out.read_text())
    assert data["case"]["description"] == EVIL
    assert data["audit"]["ok"] is True
    assert data["evidence"][0]["sha256"]
    assert set(data) >= {"case", "scope", "entities_by_type", "relations", "evidence", "timeline",
                         "audit", "generated"}
    assert oct(out.stat().st_mode & 0o777) == "0o600"


def test_bad_format(case: Case) -> None:
    with pytest.raises(ValueError):
        case.report("pdf")


def test_default_location(case: Case) -> None:
    p = case.report("md")
    assert p.parent == case.path / "reports" and p.suffix == ".md"


def _watched(case: Case) -> None:
    """The keyword and its relation are gone; the case came from someone else."""
    s = case.store
    old = Entity("organization", "Old | <b>", last_seen=5.0)
    dom = "domain:example.com"
    s.upsert_entity(old)
    s.upsert_relation(Relation(dom, old.id, "registered_by", "m", {"role": "registrar"}, 5.0))
    with s.tx() as t:
        t.execute("INSERT INTO changes(watch_id, entity_id, run_id, ts, module, kind, subject) VALUES"
                  " (1,?,'r',86400,?,'removed',?)", (dom, "m|<i>", old.id))
        t.execute("INSERT INTO runs(id, actor, input, entity_id, level_max, modules_json, started, status,"
                  " stats_json) VALUES ('r','cli','example.com',?,'passive','[]',9,'ok',?)",
                  (dom, '{"watch_id": 4, "changes": 0}'))
    s.add_note(dom, "theirs", "imported:cli")
    s.add_note(dom, "mine", "cli")
    s.set_settings({"imported": {"at": 86400.0, "sha256": "a" * 64, "missing_evidence": 3}})


@pytest.mark.parametrize("lang, gone, role, again, sender, missing", [
    ("en", "no longer shown by m|<i> since the check of 1970-01-02", "registrar",
     "repeated check (watch 4), changes: 0", "from the sender", "were not in the archive: 3"),
    ("ko", "1970-01-02 00:00:00Z 확인부터 m|<i>에 나오지 않음", "등록 기관",
     "다시 확인 (지켜보기 4번), 달라진 것 0개",
     "보낸 쪽의 메모", "증거 파일: 3개")])
def test_marks(case: Case, lang: str, gone: str, role: str, again: str, sender: str, missing: str) -> None:
    import html
    before = case.report("html", lang=lang, options=ALL).read_text()
    assert "registrar" not in before and sender not in before
    _watched(case)
    page = case.report("html", lang=lang, out=case.path / "a.html", options=ALL).read_text()
    assert "<i>" not in page
    page = html.unescape(page)
    assert page.count(gone) == 2 and f"registered by ({role})" in page and again in page
    assert page.count(sender) == 1 and missing in page
    md = case.report("md", lang=lang, out=case.path / "a.md", options=ALL).read_text()
    row = next(x for x in md.splitlines() if "Old" in x and "Z" in x and x.startswith("| ` Old"))
    assert len(re.findall(r"(?<!\\)\|", row)) == 6 and "<i>" not in _outside_code_spans(md)
    plain = md.replace("`", "").replace("\\|", "|").replace("  ", " ")
    assert plain.count("m|<i>") >= 2 and role in plain and sender in plain and "3" in plain


def test_json_marks(case: Case) -> None:
    _watched(case)
    data = json.loads(case.report("json").read_text())
    assert data["gone"]["organization:Old | <b>"] == {"since": 86400.0, "module": "m|<i>", "watch_id": 1}
    assert len(data["gone"]) == 2 and data["imported"]["missing_evidence"] == 3


@pytest.mark.parametrize("lang, both, one, person, sender", [
    ("en", "linked both ways", "linked from one side only", "strong evidence", "not checked here"),
    ("ko", "서로 연결됨", "한쪽에서만 연결함", "강한 근거", "여기서 확인하지 않음")])
def test_how_sure_a_link_is(case: Case, lang: str, both: str, one: str, person: str, sender: str) -> None:
    """Said in words in every format; only the two known values have any."""
    s, me = case.store, "domain:example.com"
    said = {"a.example": "both_ways", "b.example": "one_way", "c.example": "<i>sure</i>",
            "d.example": ["both_ways"], "e.example": {"x": 1}, "f.example": None}
    for n, (host, value) in enumerate(said.items(), 1):
        s.upsert_entity(Entity("domain", host))
        s.upsert_relation(Relation(me, f"domain:{host}", "links_to", "m", {"certainty": value}, float(n)))

    def made(fmt: str, name: str) -> str:
        return case.report(fmt, lang=lang, out=case.path / name, options=ALL).read_text()
    for fmt in ("html", "md"):
        text = made(fmt, f"a.{fmt}")
        rows = [x for x in text.splitlines() if re.search("links[_ ]to", x) and "example" in x]
        assert [both in x for x in rows] == [True] + 5 * [False]
        assert [one in x for x in rows] == [False, True] + 4 * [False]
        assert text.count(person) == 1 and "sure</i>" not in text and sender not in text
    words = {r["dst"]: r.get("certainty_text") for r in json.loads(made("json", "a.json"))["relations"]}
    assert [words[f"domain:{h}"] for h in said] == [both, one, None, None, None, None]
    s.set_settings({"imported": {"at": 86400.0, "sha256": "a" * 64, "missing_evidence": 0}})
    theirs = json.loads(made("json", "b.json"))["relations"]
    assert sum(sender in r.get("certainty_text", "") for r in theirs) == 2
    assert sender in made("html", "b.html") and sender in made("md", "b.md")


# ------------------------------------------------------------------ options, draft, order
def test_draft_and_options(case: Case) -> None:
    from osint_os.core.report_options import SECTIONS
    d = case.report_draft()
    assert d == {"title": "", "author": "", "summary": "", "sections": list(SECTIONS), "appendix": [],
                 "mask": [], "tz": "UTC"}
    case.save_report_draft({"title": " A\u202e  title ", "summary": "one\r\ntwo", "mask": ["names", "phones",
                                                            "names"]})
    d = case.report_draft()
    assert d["title"] == "A title" and d["summary"] == "one\ntwo" and d["mask"] == ["phones", "names"]
    case.save_report_draft({"author": "Me"})            # what is left out stays
    assert case.report_draft() == {**d, "author": "Me"}
    # a caller that knows nothing of the mask does not write in full what was to be hidden
    data = json.loads(case.report("json", options={"title": "Other"}).read_text())
    assert data["report"]["mask"] == ["phones", "names"] and data["report"]["title"] == "Other"
    assert case.report("md").name.startswith("report-")         # the case may be called after the person
    entry = case.audit()[-1]
    assert entry["action"] == "report.generate" and entry["params"]["mask"] == ["phones", "names"]
    assert re.fullmatch("[0-9a-f]{64}", entry["params"]["sha256"])
    assert "Me" not in str(entry) and "report" not in case.settings


@pytest.mark.parametrize("bad", [
    {"x": 1}, {"sections": ["nope"]}, {"sections": "summary"}, {"appendix": ["summary"]}, {"mask": ["faces"]},
    {"mask": [["phones"]]}, {"mask": None}, {"title": 1}, {"title": "x" * 121}, {"summary": "x" * 100_001},
    {"summary": "\ud800"}, [], "title"])
def test_bad_options(case: Case, bad) -> None:
    for call in (lambda: case.report("html", options=bad), lambda: case.save_report_draft(bad)):
        with pytest.raises(ValueError):
            call()
    assert case.report_draft()["summary"] == ""


def test_order_and_numbers(case: Case) -> None:
    s = case.store
    s.upsert_entity(Entity("image", "a.png", trust="analyst", attrs={
        "sha256": "ab" * 32, "path": "/home/me/secret/a.png", "ai_generated": {"tool": "T1"},
        "type_mismatch": "odd"}))
    sha, size = case.files.put(b"exif")
    s.add_evidence(Evidence(sha256=sha, module="media.exif", size=size, entity_ids=["image:a.png"]))
    s.start_run("r1", "cli", "a.png", "image:a.png", "passive", ["media.ocr", "media.exif"])
    s.audit_append("cli", "run.start", {"run_id": "r1", "net": "tor"})
    s.audit_append("cli", "module.error", {"run_id": "r1", "module": "media.ocr", "code": "timeout",
                                           "message": "t"})
    s.finish_run("r1", "partial", {"results": [
        {"module": "media.ocr", "outcome": "failed", "code": "timeout", "notes": []},
        {"module": "media.exif", "outcome": "found", "code": "", "notes": []},
        {"module": "infra.shodan_host", "outcome": "not_checked", "code": "needs_key", "notes": []}]})
    rows = {f["kind"]: f for f in case.findings()}
    case.set_finding_status(rows["type_mismatch"]["id"], "confirmed", "cli")
    page = case.report("html", options={"summary": "My conclusion", "author": "Me"}).read_text()
    marks = ["Me</dd>", "1. Summary and conclusion", "My conclusion", "2. Key findings", "Confirmed by",
             "does not match its name", "Not confirmed</h3>", "made by AI", "3. What could not",
             "4. Notes",
             "5. What changed", "6. Evidence", "Files examined", "7. Method", "no network used (1)"]
    at = [page.index(m) for m in marks]
    assert at == sorted(at)
    assert re.search(r"made by AI.*?<td>(E\d)</td>", page, re.DOTALL)
    cut = page[page.index("3. What could not"):page.index("4. Notes")]
    assert "took too long" in cut and "needs an access key" in cut and "a.png" in cut
    assert "Appendix" not in page and "/home/me" not in page
    n = next(e["number"] for e in json.loads(case.report("json").read_text())["evidence"]
             if e["sha256"] == sha)
    assert f"<th>{n}</th>" in page
    few = case.report("html", options={"sections": ["method", "summary"]}).read_text()
    assert "1. Summary" in few and "2. Method" in few and "Key findings" not in few
    case.set_finding_status(rows["ai_generated"]["id"], "rejected", "cli")
    for fmt in ("html", "md", "json"):
        assert "made by AI" not in case.report(fmt).read_text()
    data = json.loads(case.report("json", options={"sections": []}).read_text())        # always complete
    assert {"findings", "unchecked", "notes", "changes", "evidence", "method", "entities_by_type",
            "timeline"} <= set(data)
    assert "/home/me" not in str(data)


def test_a_check_that_worked_later_is_not_a_gap(case: Case) -> None:
    for run, outcome in (("r1", "not_checked"), ("r2", "nothing")):
        case.store.start_run(run, "cli", "example.com", "domain:example.com", "passive",
                             ["infra.shodan_host"])
        case.store.finish_run(run, "ok", {"results": [{"module": "infra.shodan_host", "outcome": outcome,
                                                       "code": "needs_key" if run == "r1" else "",
                                                       "notes": []}]})
    assert json.loads(case.report("json").read_text())["unchecked"] == []
    case.store.start_run("r3", "cli", "example.com", "domain:example.com", "passive", [])
    case.store.finish_run("r3", "cancelled", {})
    assert json.loads(case.report("json").read_text())["unchecked"] == [
        {"module": "", "code": "stopped", "message": "", "inputs": ["example.com"], "left_out": False}]


@pytest.mark.parametrize("lang, word", [("en", "left out by the investigator"), ("ko", "조사자가 제외함")])
def test_a_rejected_failure_stays_under_not_checked(case: Case, lang: str, word: str) -> None:
    s = case.store
    s.upsert_entity(Entity("person", "Jane Roe", attrs={"sanctions_check": {
        "candidates": 0, "lists": [], "not_checked": [{"list": "OFAC", "reason": "missing"}]}}))
    s.start_run("r1", "cli", "example.com", "domain:example.com", "passive", ["infra.crtsh"])
    s.audit_append("cli", "module.error", {"run_id": "r1", "module": "infra.crtsh", "code": "timeout",
                                           "message": "slow"})
    s.finish_run("r1", "partial", {})

    def part(fmt: str, **opts) -> str:
        return case.report(fmt, lang=lang, options={"sections": ["unchecked"], **opts}).read_text()

    assert word not in part("html") + part("md")
    for f in case.findings():
        if f["kind"] in ("module_failed", "list_missing"):
            case.set_finding_status(f["id"], "rejected", "gui")
    for fmt in ("html", "md"):
        text = part(fmt)
        assert text.count(word) == 2 and "OFAC" in text and "example.com" in text
        assert "Jane Roe" in text and "Jane Roe" not in part(fmt, mask=["names"])
    data = json.loads(part("json"))
    assert [(u["code"], u["left_out"]) for u in data["unchecked"]] == [("timeout", True)]
    assert [f["kind"] for f in data["left_out"]] == ["list_missing"]
    assert not {"module_failed", "list_missing"} & {f["kind"] for f in data["findings"]}
    hidden = json.loads(part("json", mask=["names"]))
    assert "Jane Roe" not in str(hidden) and hidden["left_out"][0]["id"].startswith("finding-")


def test_words_of_the_korean_report(case: Case) -> None:
    text = case.report("html", lang="ko").read_text()
    assert "근거" not in text and "허용 범위" not in text and "허락 대상" in text and "증거" in text


def test_a_name_that_cannot_exist_there_was_not_checked(case: Case) -> None:
    from osint_os.core.runtime import NOT_CHECKED_CODES
    assert "not_a_name_there" in NOT_CHECKED_CODES
    case.store.start_run("r1", "cli", "x y", "keyword:x y", "passive", ["infra.crtsh"])
    case.store.finish_run("r1", "ok", {"results": [
        {"module": "infra.crtsh", "code": "", "outcome": "not_checked", "notes": [
            {"level": "info", "message": "no", "code": "not_a_name_there"}]}]})
    opts = {"sections": ["unchecked"]}
    assert "cannot exist at that source" in case.report("html", options=opts).read_text()
    assert "있을 수 없는 이름" in case.report("html", lang="ko", options=opts).read_text()


@pytest.mark.parametrize("text, shown", [
    ("7 May 2024. It's (nearly) 50%, demo-ko", "7 May 2024\\. It's (nearly) 50%, demo-ko"),
    ("[a](b) ![a](b)", "\\[a\\]\\(b) \\!\\[a\\]\\(b)"), ("\\[a](b)", "\\\\\\[a\\]\\(b)"),
    ("<b> &lt;b&gt;", "&lt;b&gt; &amp;lt;b&amp;gt;"), ("# a\n- a\n1. a", "\\# a  \n\\- a  \n1\\. a"),
    ("a\n===\n---", "a  \n\\===  \n\\---"), ("`a` | ~~~ ***", "\\`a\\` \\| \\~\\~\\~ \\*\\*\\*"),
    ("see http://a.test, a@b.test", "see ` http://a.test, ` ` a@b.test `"), ("WWW.a.test", "` WWW.a.test `"),
    ("javascript:a", "javascript\\:a"), ("    code\n\n\tx", "code\n\nx")])
def test_md_prose(text: str, shown: str) -> None:
    assert md_prose(text) == shown


def test_md_prose_of_one_endless_word_is_fast() -> None:
    start = time.perf_counter()
    md_prose("a" * 50_000)
    assert time.perf_counter() - start < 0.5


# ------------------------------------------------------------------ hidden parts
SECRETS = ("김민수", "minsu_k", "kim.minsu", "10-1234-5678", "1012345678", "10 1234 5678")


@pytest.fixture
def private(tmp_path: Path, cfg) -> Case:
    """The same four subjects in every place that a report is made of, each written differently."""
    import hashlib
    from urllib.parse import quote
    c = Case.create(tmp_path / "cases", "minsu_k", title="김민수 사건", description="김 민 수, 010-1234-5678",
                    scope=["example.com"], config=cfg)
    s = c.store
    mail = "kim.minsu@example.com"
    img = Entity("image", "김민수_01012345678.jpg", trust="analyst", attrs={
        "sha256": "ab" * 32, "path": "/home/minsu_k/김민수.jpg", "ocr_text": "전화 010 1234 5678 김민수씨",
        "text_evidence": "cd" * 32, "fields": {"성명": "김민수", "김민수 연락처": "+82 (0)10-1234-5678"},
        "exif": {"Artist": "Minsu_K", "CreatorTool": "kim.minsu%40example.com"}, "type_mismatch": "김민수"})
    acc = Entity("account", "https://x.com/minsu_k", attrs={
        "url": "https://x.com/minsu_k", "phone": 821012345678,
        "avatar": hashlib.md5(mail.encode()).hexdigest(),
        "names": [{"minsu_k": "김민수"}]}, sources=["person.x", "김민수"], tags=["김민수"])
    known = [Entity("person", "김민수"), Entity("username", "minsu_k"), Entity("phone", "+821012345678"),
             Entity("email", mail)]
    for e in (img, acc, *known, Entity("domain", "example.com")):
        s.upsert_entity(e)
    for e in known:
        s.upsert_relation(Relation(acc.id, e.id, "mentions", "김민수", {"role": "김민수"}))
        s.add_note(e.id, f"{e.value} KIM.MINSU@EXAMPLE.COM 0082-10-1234-5678 @minsu_k", "imported:김민수")
    sha, size = c.files.put(b"x")
    s.add_evidence(Evidence(sha, "person.x",
                            f"https://a.test/{quote('김민수')}?q=kim.minsu%2540example.com&t=%2B821012345678",
                            "text/html; name=김민수", size, 5.0, [img.id, acc.id], "minsu_k"))
    s.start_run("r1", "mcp:minsu_k", "김민수", "person:김민수", "passive", ["person.maigret"])
    s.audit_append("cli", "module.error", {"run_id": "r1", "module": "person.maigret", "code": "error",
                                           "message": "no answer for minsu_k (kim.minsu@exam…"})
    s.finish_run("r1", "partial", {"results": [{"module": "person.gitxray", "outcome": "not_checked",
                                                "code": "",
                                                "notes": [{"level": "warning", "message": "김민수?",
                                                           "code": ""}]}]})
    with s.tx() as t:
        t.execute("INSERT INTO watches(entity_id, modules_json, every, created, not_checked_json) VALUES ("
                  "'phone:+821012345678', '[\"person.phone\"]', 'manual', 1, ?)", (json.dumps(
                      [{"module": "person.phone", "code": "zz", "message": "010-1234-5678"}]),))
        t.execute("INSERT INTO changes(watch_id, entity_id, run_id, ts, module, kind, subject, attr, "
                  "old_json,"
                  " new_json) VALUES (1,'person:김민수','r1',9,'person.x','changed','username:minsu_k "
                  "-has_account-> "
                  "account:https://x.com/minsu_k','김민수.tel','\"010-1234-5678\"','{\"a\":\"kim.minsu@example.com\"}')")
        t.execute("INSERT INTO changes(watch_id, entity_id, run_id, ts, module, kind, subject) VALUES"
                  " (1,'person:김민수','r1',99999999999,'person.x','removed','account:https://x.com/minsu_k')")
    c.save_report_draft({"title": "김민수 보고서", "author": "Author", "appendix": ["values", "log"],
                         "summary": "김민수씨(010.1234.5678)는 kim.minsu (at) example (dot) com 을 썼다. "
                                    "민수 김.",
                         "mask": ["phones", "emails", "names"]})
    yield c
    c.close()


@pytest.mark.parametrize("fmt", ["html", "md", "json"])
@pytest.mark.parametrize("lang", ["en", "ko"])
def test_nothing_hidden_is_left_in_the_file(private: Case, fmt: str, lang: str) -> None:
    import hashlib
    import html
    from urllib.parse import unquote
    path = private.report(fmt, lang=lang)
    raw = path.read_text()
    text = unquote(unquote(html.unescape(raw))).lower()
    # without what stands between letters: a form that was split would show here
    small = re.sub(r"[\W_]+", "", text)
    assert "김민수" not in small and "민수김" not in small and "minsu" not in small
    assert "1012345678" not in small
    assert hashlib.md5(b"kim.minsu@example.com").hexdigest() not in text
    ids = [r["id"] for r in private.relations()] + [f["id"] for f in private.findings()]
    assert not [i for i in ids if i in raw]             # hashes of the values: a guess could be checked
    assert "minsu" not in path.name and ("(가림)" if lang == "ko" else "(hidden)") in raw.replace("\\", "")
    label = "[이름 1]" if lang == "ko" else "[name 1]"
    assert label in raw.replace("\\", "") and "ab" * 32 in raw and "Author" in raw
    if fmt == "json":
        data = json.loads(raw)
        ends = {e["id"] for es in data["entities_by_type"].values() for e in es}
        assert all({r["src"], r["dst"]} <= ends for r in data["relations"])        # still one graph
        assert set(data["gone"]) <= ends | {r["id"] for r in data["relations"]} and data["gone"]
        assert data["evidence"][0]["sha256"] == private.evidence()[0]["sha256"]
        assert set(data["entities_by_type"]) == {"account", "domain", "email", "image", "person", "phone",
                                                 "username"}
    else:
        first = raw[:raw.index("1. ")]
        assert ("일부를 가렸습니다" if lang == "ko" else "Parts of this report are hidden") in first
        assert ("사진과 증거 파일은 가리지 않았습니다" if lang == "ko"
                else "Pictures and evidence files are not changed") in first


def test_only_what_was_asked_for_is_hidden(private: Case) -> None:
    text = private.report("json", options={"mask": ["phones"]}).read_text()
    assert "1012345678" not in re.sub(r"\W", "",
                                      text) and "김민수" in text and "kim.minsu@example.com" in text
    plain = private.report("html", options={"mask": []})
    assert plain.name.startswith("minsu_k-") and "hidden" not in plain.read_text().split("<header>")[1][:900]


def test_hiding_changes_no_other_word(case: Case) -> None:
    """A case without such items: the report is the same with and without, but for the name of its folder."""
    def lines(mask: list[str]) -> list[str]:
        options = {"title": "T", "appendix": ["values", "log"], "mask": mask}
        body = render(case, "html", options=options).decode()
        return [x for x in body.splitlines() if 'class="hidden"' not in x and "<dt>Case</dt>" not in x]
    assert lines([]) == lines(["phones", "emails", "names"])


def test_people_first_nothing_twice(case: Case) -> None:
    s = case.store
    s.upsert_entity(Entity("file", "form.pdf", trust="analyst", attrs={
        "dates": ["2024-05-01", "2023-01-02"], "fields": {
            "날짜": "2024-05-01", "연락처": "010-1234-5678", "이메일": "kim@example.org",
            "이름": "한가람"}}))
    for e in (Entity("phone", "+821012345678", sources=["m"]),
              Entity("email", "kim@example.org", sources=["m"]),
              Entity("email", "other@example.org", sources=["m"])):
        s.upsert_entity(e)
    for f in case.findings():
        if f["kind"] == "document_field":
            case.set_finding_status(f["id"], "confirmed", "cli")
    page = case.report("html", lang="ko").read_text()
    sure, rest = page[page.index("조사자가 확인한 것"):].split("확인되지 않은 것", 1)
    others = ("2024-05-01", "010-1234-5678", "kim@example.org")
    assert sure.index("한가람") < min(map(sure.index, others))
    rest = rest[:rest.index("3. ")]
    assert "전화번호 1개" not in rest and "날짜 2024-05-01" not in rest and "날짜 2023-01-02" in rest
    assert "이메일 2개" in rest                 # one of them is nowhere else
    kinds = [f["kind"] for f in json.loads(case.report("json").read_text())["findings"]]
    assert kinds.count("contacts") == 2 and kinds.count("date") == 2       # JSON has them all


def test_a_longer_value_in_a_field_hides_no_other(case: Case) -> None:
    s = case.store
    s.upsert_entity(Entity("file", "form.pdf", trust="analyst", attrs={
        "dates": ["1월 2일", "1 May 2024", "3 May 2024"], "fields": {
            "날짜": "11월 2일", "Date": "11 May 2024, 3 May 2024.", "이름": "한가람",
            "연락처": "jkim@example.org, https://a.example.com, 011-1234-5678"}}))
    for e in (Entity("email", "kim@example.org", sources=["m"]),
              Entity("phone", "+821012345678", sources=["m"])):
        s.upsert_entity(e)
    page = case.report("md", lang="ko").read_text().replace("\\", "")
    page = page[page.index("확인되지 않은 것"):page.index("## 3")]
    for value in ("이메일 1개", "전화번호 1개", "날짜 1월 2일", "날짜 1 May 2024"):
        assert value in page, value
    assert "날짜 3 May 2024" not in page


def test_network_words(case: Case) -> None:
    def run(name: str, module: str, outcome: str = "found") -> None:
        case.store.start_run(name, "cli", "example.com", "domain:example.com", "passive", [module])
        case.store.audit_append("cli", "run.start", {"run_id": name, "net": "direct"})
        case.store.finish_run(name, "ok", {"results": [{"module": module, "outcome": outcome, "code": "",
                                                        "notes": []}]})
    run("r1", "media.exif")
    assert "네트워크를 쓰지 않음(1회)" in case.report("html", lang="ko").read_text()
    run("r2", "infra.dns")
    run("r3", "infra.shodan_host", "not_checked")
    run("r4", "no.such_module")
    assert json.loads(case.report("json").read_text())["method"]["network"] == {"direct": 2, "none": 2}


@pytest.mark.parametrize("mask, there, not_there", [
    (["names"], ["케이스에 인물이나 사용자명, 계정으로 추가한 이름",
                "성 없이 적은 이름",
                "가리지 않기로 한 것: 전화번호, 이메일 주소."],
     ["흔하지 않은 형식"]),
    (["phones", "emails"], ["흔하지 않은 형식", "가리지 않기로 한 것: 이름."], ["성 없이 적은 이름"]),
    (["phones", "emails", "names"], ["성 없이 적은 이름", "흔하지 않은 형식"], ["가리지 않기로 한 것"])])
def test_first_page_says_what_is_covered(case: Case, mask, there, not_there) -> None:
    for fmt in ("html", "md"):
        first = case.report(fmt, lang="ko", options={"mask": mask}).read_text().split("1. 요약")[0]
        assert all(x in first for x in ("사진과 증거 파일은 가리지 않았습니다", *there))
        assert not any(x in first for x in not_there)


def test_time_is_up_means_no_file(private: Case, monkeypatch, tmp_path: Path, capsys) -> None:
    from osint_os.core import redact, report
    for seconds in (0.0, -1.0):
        monkeypatch.setattr(report, "MASK_SECONDS", seconds)
        for fmt in ("html", "md", "json"):
            with pytest.raises(redact.MaskTimeout, match="no file was written") as e:
                private.report(fmt, out=tmp_path / f"r.{fmt}")
            assert e.value.code == "mask_timeout"
            with pytest.raises(redact.MaskTimeout):
                private.report(fmt)
    assert not list(tmp_path.glob("r.*")) and not list((private.path / "reports").iterdir())
    assert all(a["action"] != "report.generate" for a in private.audit())
    monkeypatch.setattr(report, "MASK_SECONDS", 300.0)
    assert private.report("md").exists()


# --------------------------------------------------------------------------- made in advance (contract P1)
def test_what_was_made_in_advance_is_current() -> None:
    """Fails after a change of a template or a module: python -m osint_os.core.report_made"""
    from osint_os.core import report_made
    from osint_os.core.report import _env
    for file, text in report_made.made().items():
        assert Path(report_made.__file__).with_name(file).read_text(encoding="utf-8") == text, (
            f"{file} is old. Run: python -m osint_os.core.report_made")
    for fmt in ("html", "md"):          # one file for both languages
        assert report_made.compiled(_env(fmt, "ko"), fmt) == report_made.compiled(_env(fmt, "en"), fmt)


def test_another_template_or_jinja_is_read_as_before(monkeypatch) -> None:
    from osint_os.core import report_made
    from osint_os.core.report import _env
    env = _env("html", "en")
    read = []
    monkeypatch.setattr(env, "get_template", lambda name: read.append(name))
    assert report_made.template(env, "html").name == "report.html.j2" and not read
    monkeypatch.setattr(report_made.jinja2, "__version__", "9.9")
    report_made.template(env, "html")
    assert read == ["report.html.j2"]


def test_the_facts_of_the_modules_are_the_same_either_way(tmp_path, cfg) -> None:
    from osint_os.core.report import module_facts
    from osint_os.modules import REGISTRY
    with Case.create(tmp_path / "cases", "facts", config=cfg) as c:
        assert module_facts(c, "media.exif")[0] == "local" and module_facts(c, "infra.asn")[0] == "passive"
        assert module_facts(c, "no.such") is None
        fast = {name: module_facts(c, name) for name in REGISTRY}
        c.registry = REGISTRY
        assert fast == {name: module_facts(c, name) for name in REGISTRY}


def test_a_check_for_another_kind_of_input_is_no_gap() -> None:
    from osint_os.core import report
    from osint_os.core.runtime import not_meant

    for codes, name, out in (
        ({"chat_unsupported"}, "a.pdf", True), ({"other_site"}, "https://a.example/", True),
        ({"picture_unsupported"}, "a.txt", True), ({"picture_unsupported"}, "a.PNG", False),
        ({"video_unsupported"}, "a.pdf", True), ({"video_unsupported"}, "a.mov", False),
        ({"not_a_name_there"}, "jane_doe", False), ({"picture_heic"}, "a.heic", False)):
        assert not_meant(codes, name) is out, (codes, name)
        run = {"entity_id": "file:x", "input": name, "status": "ok", "results": [{
            "module": "media.codes", "outcome": "not_checked",
            "notes": [{"level": "info", "message": "m", "code": c} for c in codes]}]}
        assert bool(report._unchecked([], [run], [])) is not out


def test_times_are_in_the_chosen_zone_and_it_is_named(case: Case, capsys, monkeypatch) -> None:
    from osint_os import cli
    at = 1_700_000_000.0            # 2023-11-14 22:13:20 UTC
    case.store.upsert_entity(Entity("domain", "example.org", first_seen=at, last_seen=at))
    with case.store.tx() as c:
        c.execute("UPDATE evidence SET retrieved_at = ?", (at,))
    for fmt in ("html", "md"):
        text = render(case, fmt, options=ALL).decode()
        assert "2023-11-14 22:13" in text and "Saved (UTC)" in text and "time zone UTC" in text
        text = render(case, fmt, options={**ALL, "tz": "Asia/Seoul"}).decode()
        assert "2023-11-15 07:13" in text and "2023-11-14" not in text and "UTC" not in text
        assert "Saved (Asia/Seoul)" in text and "Last seen (Asia/Seoul)" in text
    assert "Asia/Seoul 시간대" in render(case, "html", "ko", {"tz": "Asia/Seoul"}).decode()
    for bad in ("Seoul", "../etc/passwd", "/etc/localtime", "Asia", "", None, 9):
        with pytest.raises(ValueError, match="time zone"):
            render(case, "md", options={"tz": bad})
    # a name that is hidden does not take the zone with it
    case.store.upsert_entity(Entity("username", "Seoul"))
    hidden = render(case, "html", options={"tz": "Asia/Seoul", "mask": ["names"]}).decode()
    assert "time zone Asia/Seoul" in hidden

    case.save_report_draft({"tz": "Asia/Seoul"})
    assert case.report_draft()["tz"] == "Asia/Seoul"
    assert "tz" not in case.store.settings()["report"]          # 0.9.0 refuses a draft with an unknown key
    monkeypatch.setattr(cli, "_open", lambda name: case)
    monkeypatch.setattr(Case, "close", lambda self: None)
    assert cli.main(["report", "--format", "md", "--tz", "America/New_York"]) == 0
    assert "2023-11-14 17:13" in Path(capsys.readouterr().out.strip()).read_text()
    assert cli.main(["report", "--tz", "Nowhere/Land"]) == 1
    case.store.set_settings({"report_tz": "Nowhere/Land"})
    assert case.report_draft()["tz"] == "UTC"
