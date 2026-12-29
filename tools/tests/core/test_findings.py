from __future__ import annotations

import json
import re

import pytest

from osint_os import cli
from osint_os.core.case import Case
from osint_os.core.entities import Entity, Evidence, Relation
from osint_os.core.findings import KINDS, date_readings, describe, findings, taken_at

# in test_media_findings.py
MEDIA = {"signature_altered", "signature_valid", "signature_unknown", "code", "code_secret", "video_frames",
         "looks_alike"}
# in test_site_findings.py
SITES = {"same_business_number", "shared_certificate", "young_domain", "shared_ip", "same_favicon",
         "same_picture"}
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
        "exif": {"CreatorTool": "Adobe Photoshop", "ModifyDate": "2024:05:01 10:00:00",
                 "DateTimeOriginal": "2024:04:30 18:12:09", "OffsetTimeOriginal": "+09:00"},
        "ocr_text": "07/12/2024", "ocr_confidence": 96, "dates": ["07/12/2024"], "text_evidence": "cd" * 32})
    doc = Entity("file", "case.pdf", trust="analyst", attrs={
        "fields": {"Missing person": "Tomos Sample, 19", "Last known location": "Example Bay",
                   "CASE FILE": "X",
                   "Suspected destination": "South Wales", "연락처": "010-1234-5678",
                   "생년월일": "2001-02-03"},
        "text": TAGGED, "text_evidence": sha["media.document_text"], "has_gps": False})
    geo = Entity("geo", "37.5665,126.978", sources=["media.exif"])
    mail = Entity("file", "m.eml", trust="analyst", attrs={"email": {
        "signs": [{"code": "from_decoy", "shown": "help@bank.example", "real": "x@evil.example"},
                  {"code": "return_path", "shown": "a.example", "real": "b.example", "weak": True}],
        "attachments": [{"name": "invoice.pdf.exe", "sha256": "ef" * 32,
                         "flags": ["double extension", "can run code when opened"]}, {"name": "a.pdf"}]}})
    for e in (img, doc, mail, geo, Entity("image", "phone.jpg", attrs={"exif": {"Software": "17.5.1"}}),
              Entity("email", "x@mailinator.com", trust="analyst", attrs={"disposable": True}),
              Entity("email", "a@example.com", sources=["media.document_text"]),
              Entity("email", "b@example.com", sources=["media.document_text"]),
              Entity("domain", "plain.example"),
              Entity("person", "Zdenko Quarlov", trust="analyst", attrs={"sanctions_check": {"lists": [
                  {"list": "UN", "list_date": "2026-11-01", "age_days": 53, "outdated": True}],
                  "left_out": 3, "candidates": 0, "not_checked": [
                      {"list": "UK", "reason": "missing"}, "UN", {"list": "x", "reason": "?"}]}}),
              Entity("person", "QUARLOV, Z [UN 1]", attrs={"match": {"list": "UN"}})):
        s.upsert_entity(e)
    s.upsert_relation(Relation(img.id, geo.id, "located_at", source="media.exif"))
    s.upsert_relation(Relation("domain:plain.example", geo.id, "located_at", source="x"))
    s.upsert_relation(Relation("person:Zdenko Quarlov", "person:QUARLOV, Z [UN 1]", "mentions",
                               source="person.sanctions", attrs={"match": {
                                   "score": 90, "matched_name": "QUARLOV, Z", "list": "UN", "ref": "1"}}))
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
    assert {f["kind"] for f in rows} == set(KINDS) - MEDIA - SITES
    assert len({f["id"] for f in rows}) == len(rows)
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


def test_mail_findings(case) -> None:
    rows = findings(case)
    bad, = by_kind(rows, "email_suspicious")
    assert bad["severity"] == "check" and bad["entity_id"] == "file:m.eml"
    assert bad["params"] == {"file": "m.eml", "signs": [
        {"code": "from_decoy", "shown": "help@bank.example", "real": "x@evil.example"},
        {"code": "return_path", "shown": "a.example", "real": "b.example"}]}
    exe, = by_kind(rows, "dangerous_attachment")
    assert exe["params"] == {"file": "m.eml", "name": "invoice.pdf.exe",
                             "flags": ["double_extension", "program"]}
    assert "shows help@bank.example but the address is x@evil.example" in describe(bad)
    assert "실제 주소는 x@evil.example" in describe(bad, "ko") and "이중 확장자" in describe(exe, "ko")
    assert "invoice.pdf.exe" in case.report("md").read_text() and "이중 확장자" in case.report(
        "html", lang="ko").read_text()


def test_every_sign_and_flag_of_the_module_has_words() -> None:
    from osint_os.core import findings as f
    from osint_os.modules.media import email_file
    assert set(f.SIGNS) == set(email_file._SIGNS)
    got = email_file.analyse(b"From: a@b.example\nContent-Type: application/x; "
                             b"name=\"a\xe2\x80\xae.pdf.exe\"\n\nx", [])
    assert {f._ATTACHMENT_FLAGS[x] for x in got["attachments"][0]["flags"]} == set(f.ATTACHMENT_FLAGS)


def test_weak_signs_alone_are_no_finding(tmp_path, cfg) -> None:
    with Case.create(tmp_path / "cases", "e", config=cfg) as c:
        c.store.upsert_entity(Entity("file", "n.eml", attrs={"email": {
            "signs": [{"code": "return_path", "shown": "a", "real": "b", "weak": True}], "attachments": []}}))
        assert c.findings() == []


def _one(cfg, tmp_path, name: str, **attrs):
    with Case.create(tmp_path / "cases", None, title="t", config=cfg) as c:
        c.store.upsert_entity(Entity("file", name, attrs=attrs))
        return c.findings()


def test_flags_and_stray_spaces_are_no_hidden_message(tmp_path, cfg) -> None:
    england = "\U0001f3f4" + "".join(chr(0xE0000 + ord(c)) for c in "gbeng") + "\U000e007f"
    assert _one(cfg, tmp_path, "a.txt", text=f"go {england}!", fields={"Team": england}) == []
    stray, = _one(cfg, tmp_path, "a.txt", text="한국\u200b어")
    assert stray["severity"] == "info" and stray["params"]["characters"] == ["U+200B"]
    secret = "".join(chr(0xE0000 + ord(c)) for c in "send money")
    said, = _one(cfg, tmp_path, "a.txt", text=f"hi{secret} \U0001f3f4{secret}", fields={"x": secret})
    assert said["severity"] == "check" and said["params"]["text"] == "send money"      # once
    bits, = _one(cfg, tmp_path, "a.txt", text="a" + "\u200b\u200c" * 8)
    assert bits["severity"] == "check"
    assert _one(cfg, tmp_path, "a.txt", text="a\u202eb")[0]["severity"] == "check"


def test_empty_fields_and_log_files_are_left_out(tmp_path, cfg) -> None:
    kept = _one(cfg, tmp_path, "a.txt",
                fields={"Contact": "none", "Phone": "Disabled", "Name": "Kim", "주소": "없음"})
    assert [f["params"]["value"] for f in kept] == ["Kim"]
    for name in ("syslog.log", "syslog.log (sha256:0a1b2c3d)"):
        assert _one(cfg, tmp_path, name, fields={"name": "eth0"}) == []


def test_a_verdict_does_not_cover_what_comes_later(case) -> None:
    group = by_kind(findings(case), "contacts")[0]["id"]
    case.set_finding_status(group, "rejected", "gui")
    for n in (1, 2):                    # each new list can be judged, too
        case.store.upsert_entity(Entity("email", f"new{n}@example.com", sources=["m"]))
        old, *_, new = by_kind(findings(case), "contacts")
        assert new["status"] == "open" and new["params"]["values"] == [f"new{n}@example.com"]
        assert new["id"] != group
        case.set_finding_status(new["id"], "confirmed", "gui")
    assert len(by_kind(findings(case), "contacts")) == 3
    case.set_finding_status(group, "open", "gui")          # undo: nothing is lost
    merged, = by_kind(findings(case), "contacts")
    assert merged["status"] == "open" and merged["params"]["count"] == 4

    failed = by_kind(findings(case), "module_failed")[0]["id"]
    case.set_finding_status(failed, "rejected", "gui")
    case.store.start_run("r9", "cli", "x", "file:case.pdf", "passive", [])
    case.store.audit_append("cli", "module.error", {"run_id": "r9", "module": "media.hashes",
                                                    "code": "timeout", "message": "timed out"})
    again, = by_kind(findings(case), "module_failed")
    assert again["status"] == "open" and again["params"]["code"] == "timeout"
    hidden = by_kind(findings(case), "hidden_text")[0]["id"]
    case.set_finding_status(hidden, "rejected", "gui")
    case.store.upsert_entity(Entity("file", "case.pdf", attrs={"text": "x\u2066y"}))
    assert by_kind(findings(case), "hidden_text")[0]["status"] == "open"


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
    assert html.index("Key findings") < html.index("Notes</h2>") < html.index("Evidence</h2>")
    findings_part = html[html.index("Key findings"):html.index("Notes</h2>")]
    assert "GPT-4o" in findings_part and "confirmed" in findings_part and "not verified" in findings_part
    assert "does not match its name" not in findings_part
    assert "line one\n&lt;b&gt;line&lt;/b&gt; two" in html and "x" * 900 in html
    assert "max-height" not in html and "overflow:" not in html        # nothing is cut off on paper
    assert re.search(r"@media print\{.*thead\{display:table-header-group\}tr[^{]*\{break-inside:avoid\}",
                     html, re.DOTALL)
    assert "박서준 사건" in html and '<html lang="en">' in html
    md = case.report("md").read_text()
    assert "Key findings\n" in md and "x" * 900 in md and "<b>" not in re.sub(r"(`+) .*? \1", "", md)
    data = json.loads(case.report("json").read_text())
    assert data["findings"] and data["notes"][0]["text"].startswith("line one")


def test_report_in_korean(case) -> None:
    html = case.report("html", lang="ko").read_text()
    assert '<html lang="ko">' in html and "핵심 발견" in html and "메모</h2>" in html
    assert "Key findings" not in html
    assert "핵심 발견\n" in case.report("md", lang="ko").read_text()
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
    assert rc == 0 and "same subject" in out and "confirmed" not in out     # contract X3
    assert run(capsys, "findings", "confirm", "--case", "f")[0] == 1
    assert run(capsys, "findings", "reject", "0000", "--case", "f")[0] == 2
    rc, out, _ = run(capsys, "entities", "--type", "email", "--q", "mailin", "--case", "f")
    assert rc == 0 and out.startswith("email:x@mailinator.com") and "a@example" not in out
    assert run(capsys, "note", "file:case.pdf", "내 메모", "--case", "f")[0] == 0
    assert run(capsys, "note", "file:nope", "x", "--case", "f")[0] == 2
    assert run(capsys, "note", "file:case.pdf", "  ", "--case", "f")[0] == 1
    rc, out, _ = run(capsys, "show", "file:case.pdf", "--case", "f")
    assert rc == 0 and "내 메모" in out and "Example Bay" in out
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


def test_time_of_the_picture_keeps_its_own_offset(case) -> None:
    f, = by_kind(findings(case), "taken")
    assert f["params"] == {"file": "a.png", "time": "2024-04-30 18:12", "zone": "+09:00",
                           "value": "2024-04-30 18:12 (+09:00)"} and f["severity"] == "info"
    for fmt in ("html", "md"):
        text = case.report(fmt).read_text()
        assert "2024-04-30 18:12 (+09:00)" in text and "18:12 UTC" not in text


@pytest.mark.parametrize("exif, picture, want", [
    ({"DateTimeOriginal": "2024:05:01 18:12:00"}, True, ("2024-05-01 18:12", "")),
    ({"DateTimeOriginal": "2024:05:01 18:12:00.55-05:30"}, True, ("2024-05-01 18:12", "-05:30")),
    ({"DateTimeOriginal": "2024:05:01 18:12:00Z"}, True, ("2024-05-01 18:12", "+00:00")),
    ({"DateTimeOriginal": "2024:05:01 18:12:00", "OffsetTimeOriginal": "<b>"}, True,
     ("2024-05-01 18:12", "")),
    # the offset belongs to the other field
    ({"CreateDate": "2024:05:01 18:12:00", "OffsetTimeOriginal": "+09:00"}, True,
     ("2024-05-01 18:12", "")),
    ({"CreateDate": "2024:05:01 18:12:00"}, False, None),
    ({"DateTimeOriginal": "0000:00:00 00:00:00"}, True, None),
    ({"DateTimeOriginal": "2024:13:01 00:00:00"}, True, None), ({"DateTimeOriginal": 7}, True, None),
    ({}, True, None)])
def test_taken_at(exif: dict, picture: bool, want) -> None:
    assert taken_at(exif, picture=picture) == want


def test_notes_of_an_ai_are_marked_in_the_report(case) -> None:
    ent = Entity("account", "https://b.example/kim", sources=["person.x"])
    case.store.upsert_entity(ent)
    case.add_note(ent.id, "[someone_else] a cafe", "mcp:claude")
    case.add_note(ent.id, "[sure] mine", "gui")
    html = case.report("html").read_text()
    assert "written by an AI, not checked by a person: somebody else" in html and "[someone_else]" not in html
    assert "[sure] mine" in html and "somebody else, says an AI" in html


def test_a_picture_that_cannot_be_made_here_is_nothing_to_check_once_the_page_was_read(case) -> None:
    def ran(action: str, **more) -> None:
        n = case.store.count("audit")
        case.store.start_run(f"r{n}", "mcp:x", "u", "url:https://a.example/", "direct", ["web.page"])
        case.store.audit_append("mcp:x", action, {"run_id": f"r{n}", "module": "web.page", **more})
    case.store.upsert_entity(Entity("url", "https://a.example/"))

    def failed() -> list[str]:
        return [f["params"]["code"] for f in findings(case)
                if f["kind"] == "module_failed" and f["module"] == "web.page"]
    ran("module.error", code="not_installed", message="no WebKit")
    assert failed() == ["not_installed"]
    ran("module.finish")
    assert failed() == []
    ran("module.error", code="not_installed", message="no WebKit")
    assert failed() == []
    ran("module.error", code="blocked", message="refused")
    assert failed() == ["blocked"]
