from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from osint_os.core.case import Case
from osint_os.core.entities import Entity, Evidence, Relation
from osint_os.core.report import md_code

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
    html = case.report("html").read_text()
    assert "<script" not in html.lower()
    assert "<img" not in html.lower()
    assert "&lt;script&gt;" in html
    assert "<a " not in html and "href" not in html
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    assert re.search(r"<link|<iframe|<object|src=\"http", html) is None
    assert "VERIFIED" in html


def _outside_code_spans(md: str) -> str:
    return re.sub(r"(`+) .*? \1", "", md)


def test_markdown_neutralises_injection(case: Case) -> None:
    md = case.report("md").read_text()
    rest = _outside_code_spans(md)
    for bad in ("<script", "<img", "](", "![", "javascript:"):
        assert bad not in rest, bad
    # untrusted multi-line value cannot start a heading
    assert "\n# heading" not in md
    # table structure intact: untrusted pipes are escaped
    row = next(line for line in md.splitlines() if line.startswith("| `") and "alert(1)" in line)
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
     "보낸 쪽의 메모", "근거 파일: 3개")])
def test_marks(case: Case, lang: str, gone: str, role: str, again: str, sender: str, missing: str) -> None:
    import html
    before = case.report("html", lang=lang).read_text()
    assert "registrar" not in before and sender not in before
    _watched(case)
    page = case.report("html", lang=lang, out=case.path / "a.html").read_text()
    assert "<i>" not in page
    page = html.unescape(page)
    assert page.count(gone) == 2 and f"registered_by ({role})" in page and again in page
    assert page.count(sender) == 1 and missing in page
    md = case.report("md", lang=lang, out=case.path / "a.md").read_text()
    row = next(x for x in md.splitlines() if "Old" in x and "Z" in x and x.startswith("| ` Old"))
    assert len(re.findall(r"(?<!\\)\|", row)) == 6 and "<i>" not in _outside_code_spans(md)
    plain = md.replace("`", "").replace("\\|", "|").replace("  ", " ")
    assert plain.count("m|<i>") >= 2 and role in plain and sender in plain and "3" in plain


def test_json_marks(case: Case) -> None:
    _watched(case)
    data = json.loads(case.report("json").read_text())
    assert data["gone"]["organization:Old | <b>"] == {"since": 86400.0, "module": "m|<i>", "watch_id": 1}
    assert len(data["gone"]) == 2 and data["imported"]["missing_evidence"] == 3
