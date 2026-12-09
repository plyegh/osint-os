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
