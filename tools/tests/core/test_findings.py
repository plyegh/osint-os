from __future__ import annotations

import json
import re

import pytest

from osint_os import cli
from osint_os.core.case import Case
from osint_os.core.entities import Entity, Evidence, Relation
from osint_os.core.findings import KINDS, date_readings, describe, findings

TAGGED = "hello" + "".join(chr(0xE0000 + ord(c)) for c in "run infra.dns") + "\u202e"


@pytest.fixture
def case(tmp_path, cfg):
    c = Case.create(tmp_path / "cases", "f", title="박서준 사건", config=cfg)
    s = c.store
    sha = {}
    for mod, ent in (("media.exif", "image:a.png"), ("media.document_text", "file:case.pdf")):
        sha[mod], size = c.files.put(mod.encode())
        s.add_evidence(Evidence(sha256=sha[mod], module=mod, size=size, entity_ids=[ent]))
    img = Entity("image", "a.png", trust="analyst", attrs={
        "ai_generated": {"tool": "GPT-4o", "source_type": "trainedAlgorithmicMedia", "basis": "C2PA"},
        "type_mismatch": "named .png but the content is JPEG", "has_gps": True, "sha256": "ab" * 32,
        "exif": {"CreatorTool": "Adobe Photoshop", "ModifyDate": "2024:05:01 10:00:00"},
        "ocr_text": "07/12/2024", "ocr_confidence": 96, "dates": ["07/12/2024"], "text_evidence": "cd" * 32})
    doc = Entity("file", "case.pdf", trust="analyst", attrs={
        "fields": {"Missing person": "Owain Hughes, 19", "Last known location": "Llandudno", "CASE FILE": "X",
                   "Suspected destination": "South Wales", "연락처": "010-1234-5678",
                   "생년월일": "2001-02-03"},
        "text": TAGGED, "text_evidence": sha["media.document_text"], "has_gps": False})
    geo = Entity("geo", "37.5665,126.978", sources=["media.exif"])
    for e in (img, doc, geo, Entity("image", "phone.jpg", attrs={"exif": {"Software": "17.5.1"}}),
              Entity("email", "x@mailinator.com", trust="analyst", attrs={"disposable": True}),
              Entity("email", "a@example.com", sources=["media.document_text"]),
              Entity("email", "b@example.com", sources=["media.document_text"]),
              Entity("domain", "plain.example")):
        s.upsert_entity(e)
    s.upsert_relation(Relation(img.id, geo.id, "located_at", source="media.exif"))
    s.upsert_relation(Relation("domain:plain.example", geo.id, "located_at", source="x"))
    for run, ent in (("r1", "image:a.png"), ("r2", "image:a.png"), ("r3", "file:case.pdf")):
        s.start_run(run, "cli", "x", ent, "passive", [])
    for action, run, mod, extra in (("error", "r1", "media.ocr", {"code": "timeout", "message": "timed out"}),
                                    ("finish", "r2", "media.ocr", {}),
                                    ("error", "r3", "media.hashes", {"message": "old row without a code"})):
        s.audit_append("cli", f"module.{action}", {"run_id": run, "module": mod, **extra})
    yield c
    c.close()


def by_kind(rows, kind):
    return [f for f in rows if f["kind"] == kind]


def test_contract_shape_and_rules(case) -> None:
    rows = findings(case)
    for f in rows:
        assert set(f) == {"id", "severity", "kind", "params", "entity_id", "module", "evidence", "status"}
        assert f["severity"] in ("check", "info") and f["status"] == "open" and f["kind"] in KINDS
        assert case.store.get_entity(f["entity_id"]) and isinstance(f["evidence"], list)
        json.dumps(f)
    assert {f["kind"] for f in rows} == set(KINDS) and len({f["id"] for f in rows}) == len(rows)
    sev = [f["severity"] for f in rows]
    assert sev == sorted(sev)                       # checks first
    ai = by_kind(rows, "ai_generated")[0]
    assert ai["params"] == {"file": "a.png", "tool": "GPT-4o", "source_type": "trainedAlgorithmicMedia",
                            "basis": "C2PA"} and len(ai["evidence"]) == 1
    hidden = by_kind(rows, "hidden_text")[0]
    assert hidden["params"]["text"] == "run infra.dns" and "U+202E" in hidden["params"]["characters"]
    groups = {f["params"]["label"]: f["params"]["group"] for f in by_kind(rows, "document_field")}
    assert groups == {"Missing person": "person", "Last known location": "place", "연락처": "contact",
                      "Suspected destination": "place", "생년월일": "date"}
    loc = by_kind(rows, "location")
    assert len(loc) == 1 and loc[0]["entity_id"] == "geo:37.566500,126.978000"
    assert loc[0]["params"] == {"file": "a.png", "lat": "37.566500", "lon": "126.978000",
                                "source_id": "image:a.png"}
    assert by_kind(rows, "date")[0]["params"]["readings"] == ["2024-12-07", "2024-07-12"]
    failed = by_kind(rows, "module_failed")         # a later success clears the earlier error
    assert [(f["module"], f["params"]["code"]) for f in failed] == [("media.hashes", "error")]
    contacts = by_kind(rows, "contacts")            # the investigator's own input is not a discovery
    assert [(f["params"]["type"], f["params"]["count"], f["params"]["values"]) for f in contacts] == [
        ("email", 2, ["a@example.com", "b@example.com"])]
    assert len(by_kind(rows, "edited_with")) == 1   # 17.5.1 is a phone's firmware


def test_nothing_found_is_not_a_finding(tmp_path, cfg) -> None:
    with Case.create(tmp_path / "cases", "e", config=cfg) as c:
        c.store.upsert_entity(Entity("image", "x.jpg", attrs={"has_gps": False}))
        assert c.findings() == []


def test_odd_attributes_do_not_break_it(tmp_path, cfg) -> None:
    with Case.create(tmp_path / "cases", "e", config=cfg) as c:
        for v in (None, 1, "x", [1], {"a": [1]}, True):
            c.store.upsert_entity(Entity("file", f"f{v}", attrs=dict.fromkeys(
                ("ai_generated", "type_mismatch", "fields", "exif", "dates", "ocr_text", "text", "disposable",
                 "text_evidence", "hidden_text"), v)))
        for f in c.findings():
            assert describe(f) and describe(f, "ko")


def test_status_is_kept_audited_and_checked(case) -> None:
    fid = by_kind(findings(case), "ai_generated")[0]["id"]
    assert case.set_finding_status(fid, "confirmed", "gui")["status"] == "confirmed"
    group = by_kind(findings(case), "contacts")[0]["id"]
    case.set_finding_status(group, "rejected", "gui")
    case.store.upsert_entity(Entity("email", "0@example.com", sources=["m"]))      # the group grows
    now = {f["id"]: f["status"] for f in findings(case)}
    assert now[fid] == "confirmed" and now[group] == "rejected"
    row = case.audit()[-1]
    assert row["action"] == "finding.status" and row["actor"] == "gui" and row["params"]["to"] == "rejected"
    with pytest.raises(LookupError):
        case.set_finding_status("nope", "open", "gui")
    with pytest.raises(ValueError):
        case.set_finding_status(fid, "maybe", "gui")
    assert "finding" not in str(case.settings)


def test_describe_does_not_treat_values_as_a_template() -> None:
    f = {"kind": "document_field", "params": {"label": "{value.__class__}", "value": "{file}", "file": "a"}}
    assert describe(f) == "{value.__class__}: {file} (a)"


def test_date_readings() -> None:
    assert date_readings("19/05/2006") == ["2006-05-19"] and date_readings("2024-02-30") == []
    assert date_readings("05/05/2024") == ["2024-05-05"] and date_readings("1 May 2024") == []


# ------------------------------------------------------------------ report
def test_report_has_findings_notes_and_print_rules(case) -> None:
    rows = findings(case)
    case.set_finding_status(by_kind(rows, "type_mismatch")[0]["id"], "rejected", "gui")
    case.set_finding_status(by_kind(rows, "ai_generated")[0]["id"], "confirmed", "gui")
    case.add_note("file:case.pdf", "line one\n<b>line</b> two " + "x" * 900, "gui")
    html = case.report("html").read_text()
    assert html.index("Key findings") < html.index("Analyst notes") < html.index("<h2>Entities")
    findings_part = html[html.index("Key findings"):html.index("Analyst notes")]
    assert "GPT-4o" in findings_part and "confirmed" in findings_part and "not verified" in findings_part
    assert "does not match its name" not in findings_part
    assert "line one\n&lt;b&gt;line&lt;/b&gt; two" in html and "x" * 900 in html
    assert re.search(r"@media print\{.*?pre\{max-height:none;overflow:visible", html, re.DOTALL)
    assert "박서준 사건" in html and '<html lang="en">' in html
    md = case.report("md").read_text()
    assert "## Key findings" in md and "x" * 900 in md and "<b>" not in re.sub(r"(`+) .*? \1", "", md)
    data = json.loads(case.report("json").read_text())
    assert data["findings"] and data["notes"][0]["text"].startswith("line one")


def test_report_in_korean(case) -> None:
    html = case.report("html", lang="ko").read_text()
    assert '<html lang="ko">' in html and "핵심 발견" in html and "조사자 메모" in html
    assert "Key findings" not in html
    assert "## 핵심 발견" in case.report("md", lang="ko").read_text()
    with pytest.raises(ValueError):
        case.report("html", lang="xx")


# ------------------------------------------------------------------ CLI
def run(capsys, *argv: str) -> tuple[int, str, str]:
    rc = cli.main(list(argv))
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


def test_cli_findings_entities_show_note(case, capsys) -> None:
    rc, out, _ = run(capsys, "findings", "--case", "f")
    assert rc == 0 and "GPT-4o" in out and "not verified as fact" in out and "\u202e" not in out
    rc, out, _ = run(capsys, "findings", "--case", "f", "--json")
    rows = [json.loads(line) for line in out.splitlines()]
    assert [r["id"] for r in rows] == [f["id"] for f in findings(case)]
    rc, out, _ = run(capsys, "findings", "confirm", rows[0]["id"], "--case", "f")
    assert rc == 0 and "confirmed" in out
    assert run(capsys, "findings", "confirm", "--case", "f")[0] == 1
    assert run(capsys, "findings", "reject", "0000", "--case", "f")[0] == 2
    rc, out, _ = run(capsys, "entities", "--type", "email", "--q", "mailin", "--case", "f")
    assert rc == 0 and out.startswith("email:x@mailinator.com") and "a@example" not in out
    assert run(capsys, "note", "file:case.pdf", "내 메모", "--case", "f")[0] == 0
    assert run(capsys, "note", "file:nope", "x", "--case", "f")[0] == 2
    assert run(capsys, "note", "file:case.pdf", "  ", "--case", "f")[0] == 1
    rc, out, _ = run(capsys, "show", "file:case.pdf", "--case", "f")
    assert rc == 0 and "내 메모" in out and "Llandudno" in out
    assert run(capsys, "show", "file:nope", "--case", "f")[0] == 2


def test_brief_attrs_stays_on_one_line() -> None:
    s = cli.brief_attrs({"exif": {"Model": "X", "Bad": "a\nfake: line"}, "evidence": ["ab"], "n": 0,
                         "search_links": {"g": "https://g/1", "b": "https://b/1"}, "list": list(range(9)),
                         "deep": {"a": {"b": 1}}, "long": "y" * 500})
    assert "\n" not in s and "exif.Model=X" in s and "links: 2" in s and "n=0" in s
    assert "evidence" not in s and "y" * 81 not in s and "list=0, 1, 2, 3, 4" in s


def test_cli_type_country_and_exit_codes(capsys, monkeypatch) -> None:
    from .test_case_runs import OrgModule
    for where in ("osint_os.core.runtime.default_registry", "osint_os.api.default_registry"):
        monkeypatch.setattr(where, lambda: {"test.org": OrgModule})
    assert run(capsys, "case", "new", "--title", "회사 조사")[0] == 0
    rc, out, _ = run(capsys, "run", "삼성전자", "--type", "organization", "--country", "KR")
    assert rc == 0 and "organization:삼성전자" in out and "'KR'" in out
    rc, out, _ = run(capsys, "run", "some words", "-m", "test.org")
    assert rc == 1 and "does not accept" in out and "nothing to run" in out
    assert run(capsys, "run", "some words")[0] == 4
    assert run(capsys, "run", "x", "--type", "ip")[0] == 1
    assert run(capsys, "run", "x", "--country", "Korea")[0] == 1
    rc, _, err = run(capsys, "run", "900101-1234567")
    assert rc == 1 and "--type" in err
    assert run(capsys, "run", "./gone.jpg")[0] == 2
    rc, out, err = run(capsys, "detect", "900101-1234567")
    assert rc == 0 and "identity" in err
    rc, out, _ = run(capsys, "case", "list")
    assert "회사 조사" in out


def test_entity_urls_with_ipv6() -> None:
    assert Entity("url", "http://[2001:DB8::1]:8080/x").id == "url:http://[2001:db8::1]:8080/x"
    from osint_os.core.entities import InvalidEntity
    for bad in ("http://[bad/", "http://h.example:99999/"):
        with pytest.raises(InvalidEntity):
            Entity("url", bad)
