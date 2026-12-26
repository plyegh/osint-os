"""Signatures, codes, frames and pictures that look alike: in words, in both languages, in the report."""
# ruff: noqa: E501 - tables of examples
from __future__ import annotations

import json
import re

import pytest

from osint_os.core.case import Case
from osint_os.core.entities import Entity, Evidence, Relation
from osint_os.core.findings import describe, findings, short_time
from osint_os.core.report import note_text
from osint_os.modules.media._notes import NOTES, REASONS, SECRETS

ALL = {"appendix": ["values", "log"]}


@pytest.fixture
def case(tmp_path, cfg):
    c = Case.create(tmp_path / "cases", "m", config=cfg)
    s = c.store
    sha = {}

    def evidence(module, data, *ids):
        sha[data], size = c.files.put(data.encode())
        s.add_evidence(Evidence(sha256=sha[data], module=module, size=size, entity_ids=list(ids)))
        return sha[data]
    for name, sig in {
            "z.jpg": {"result": "altered", "signer": "Example <News>"},
            "valid.jpg": {"result": "valid", "signer": "Example News", "tool": "Camera 1", "list_date": "2026-11-01"},
            "new.jpg": {"result": "unknown_signer", "signer": "Somebody", "reason": "not_listed"},
            "revoked.jpg": {"result": "unknown_signer", "signer": "Gone", "reason": "revoked"},
            "none.jpg": {"result": "none"}}.items():
        s.upsert_entity(Entity("image", name, trust="analyst", attrs={
            "c2pa": sig, "evidence": evidence("media.signature", name, f"image:{name}")}))
    s.upsert_entity(Entity("image", "qr.png", trust="analyst", attrs={
        "codes_evidence": evidence("media.codes", "codes", "image:qr.png", "image:a copy.png"), "codes": [
            {"format": "QR", "kind": "url", "text": "https://example.org/menu"},
            {"format": "QR", "kind": "wifi", "network": "Cafe Net", "withheld": False},
            {"format": "QR", "kind": "two_factor", "withheld": True, "text": "never shown"}]}))
    s.upsert_entity(Entity("image", "a copy.png", trust="analyst"))
    s.upsert_entity(Entity("file", "v.mp4", trust="analyst", attrs={
        "frame_count": 2, "frame_times": ["00:00:00.000", "00:00:04.100"],
        "frames_overview": evidence("media.frames", "overview", "file:v.mp4")}))
    for n, at in enumerate(("00:00:00.000", "00:00:04.100")):
        e = Entity("image", f"v.mp4 @ {at}", attrs={"role": "video_frame", "time_code": at},
                   sources=["media.frames"])
        s.upsert_entity(e)
        evidence("media.frames", f"frame {n}", e.id)
        s.upsert_relation(Relation(e.id, "file:v.mp4", "derived_from", "media.frames", {"role": "video_frame"}))
    s.upsert_relation(Relation("image:new.jpg", "image:valid.jpg", "links_to", "media.hashes",
                               {"role": "looks_alike", "distance": 3}))
    c.sha = sha
    yield c
    c.close()


def test_what_is_said(case) -> None:
    rows = findings(case)
    said = {(f["kind"], f["params"].get("file")): (f["severity"], describe(f), describe(f, "ko")) for f in rows}
    level, en, ko = said["signature_altered", "z.jpg"]
    assert level == "check" and en.startswith("Warning: z.jpg does not match its signature")
    assert ko.startswith("주의: z.jpg") and "Example <News>" in en and "Example <News>" in ko
    level, en, ko = said["signature_valid", "valid.jpg"]
    assert level == "info" and "signed by Example News with Camera 1" in en and "2026-11-01" in ko
    level, en, ko = said["signature_unknown", "new.jpg"]
    assert level == "info" and "not on the list" in en and "목록에 없음" in ko
    assert said["signature_unknown", "revoked.jpg"][0] == "check"
    assert not [k for k in said if k[1] == "none.jpg"]
    codes = sorted(describe(f) for f in rows if f["kind"] == "code")
    assert codes == ["qr.png holds a code (QR, Wi-Fi network): Cafe Net",
                     "qr.png holds a code (QR, web address): https://example.org/menu"]
    level, en, ko = said["code_secret", "qr.png"]
    assert level == "check" and "key of a two-factor login" in en and "2단계 인증 키" in ko
    assert "never shown" not in json.dumps(rows)
    _, en, ko = said["video_frames", "v.mp4"]
    assert en == "2 pictures were taken from the video v.mp4, at 0:00, 0:04.1" and "장면 2개" in ko
    assert "new.jpg looks like valid.jpg (distance 3 of 64)" in said["looks_alike", "new.jpg"][1]


def test_evidence(case) -> None:
    by = {f["kind"]: f["evidence"] for f in findings(case)}
    assert by["signature_altered"] == [case.sha["z.jpg"]] and by["code"] == [case.sha["codes"]]
    assert set(by["video_frames"]) == {case.sha[x] for x in ("overview", "frame 0", "frame 1")}


@pytest.mark.parametrize("bad", [
    {"c2pa": "altered", "codes": "x", "frame_times": 3},
    {"c2pa": {"result": ["altered"], "signer": 4}, "codes": [1, None, {}], "frame_times": [None, 5]},
    {"c2pa": {"result": "altered", "signer": {"a": 1}, "reason": ["x"]}, "frame_times": ["x"], "frame_count": "9",
     "codes": [{"kind": ["url"], "format": {}, "text": 5, "network": []}] * 60, "codes_evidence": 7}])
def test_a_strange_form_breaks_nothing(case, bad) -> None:
    case.store.upsert_entity(Entity("image", "bad.jpg", trust="analyst", attrs=bad))
    assert all(describe(f) and describe(f, "ko") for f in findings(case))
    assert case.report("html").exists()


def test_times() -> None:
    assert [short_time(x) for x in ("00:00:04.100", "01:02:03.000", "00:12:00.250", "x")] == [
        "0:04.1", "1:02:03", "12:00.25", "x"]


@pytest.mark.parametrize(("lang", "warning", "alike", "pictures"), [
    ("en", "Warning: z.jpg does not match its signature", "looks like valid.jpg", "2 pictures were taken"),
    ("ko", "주의: z.jpg 파일이 서명과 맞지 않음", "비슷해 보임", "장면 2개를 뽑음")])
def test_in_the_report(case, lang, warning, alike, pictures) -> None:
    case.save_report_draft(ALL)
    page = case.report("html", lang=lang).read_text(encoding="utf-8")
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))
    assert all(x in text for x in (warning, alike, pictures, "https://example.org/menu"))
    assert "<News>" not in page and "Example &lt;News&gt;" in page
    first = min((m.start(), k) for k in (warning, alike, pictures, "holds a code", "코드 (QR")
                for m in re.finditer(re.escape(k), text))
    assert first[1] == warning                                     # the changed file comes first
    md = case.report("md", lang=lang).read_text(encoding="utf-8")
    assert re.search(r"qr\.png.{0,20}a copy\.png", md)            # all items of one evidence file, the first added first
    data = json.loads(case.report("json").read_text(encoding="utf-8"))
    row = next(e for e in data["evidence"] if len(e["entity_ids"]) > 1)
    assert row["entity_ids"] == ["image:qr.png", "image:a copy.png"]


@pytest.mark.parametrize("code", sorted(NOTES))
def test_notes_in_korean(code) -> None:
    en, ko = NOTES[code]
    names = set(re.findall(r"\{(\w+)\}", en))
    assert names == set(re.findall(r"\{(\w+)\}", ko))
    said = note_text(code, en.format(**{n: f"<{n}(1)>" for n in names}), True)
    assert said == ko.format(**{n: f"<{n}(1)>" for n in names})
    assert note_text(code, "x", False) == "x" and "{" not in note_text(code, "something else", True)


def test_kinds_and_reasons_in_korean() -> None:
    en, ko = NOTES["code_secret"]
    assert note_text("code_secret", en.format(kind=SECRETS["private_key"][0]), True) == ko.format(kind="개인 키")
    en, ko = NOTES["c2pa_unknown_signer"]
    values = {"signer": "X", "date": "2026-11-01"}
    assert note_text("c2pa_unknown_signer", en.format(reason=REASONS["revoked"][0], **values), True) == ko.format(
        reason=REASONS["revoked"][1], **values)


@pytest.mark.parametrize("fmt", ["html", "md", "json"])
def test_no_folder_of_this_computer_in_a_report(case, tmp_path, monkeypatch, fmt) -> None:
    monkeypatch.setenv("HOME", "/home/kimpark")
    inputs = (("r1", "/home/kimpark/My Cases/holiday.mp4", "file:holiday.mp4"),
              ("r2", "/data/Kim Park/two.mp4", None), ("r3", "file:///data/Kim%20Park/three.mp4", None),
              ("r4", "https://example.org/data/page", "url:https://example.org/data/page"))
    big = NOTES["picture_too_big"][0].format(size="9x9", need=900, most=768)
    for run, text, eid in inputs:
        case.store.start_run(run, "cli", text, eid, "passive", ["media.codes"])
        case.store.audit_append("cli", "module.error", {"run_id": run, "module": "media.x", "code": "error",
                                                        "message": f"cannot read {text}"})
        case.store.finish_run(run, "partial", {"results": [
            {"module": "media.codes", "outcome": "not_checked", "code": "picture_too_big",
             "notes": [{"level": "warning", "code": "picture_too_big", "message": big}]},
            {"module": "media.exif", "outcome": "not_checked", "code": "error",
             "notes": [{"level": "warning", "code": "", "message": f"cannot open {text}"}]}]})
    case.save_report_draft(ALL)
    text = case.report(fmt, lang="ko").read_text(encoding="utf-8")
    for word in ("kimpark", "Kim Park", "Kim%20Park", "My Cases", str(tmp_path)):
        assert word not in text, text[max(0, text.find(word) - 200):text.find(word) + 100]
    for name in ("holiday.mp4", "two.mp4", "three.mp4", "example.org/data/page"):
        assert name in text.replace("\\", "")
    assert "너무 커서" in text and "too big to be opened" not in text


def test_a_scene_of_a_video_is_one_finding(case) -> None:
    s, frames = case.store, [f"image:v.mp4 @ {at}" for at in ("00:00:00.000", "00:00:04.100")]
    said = lambda: [f for f in findings(case) if f["kind"] == "looks_alike" and "v.mp4" in str(f["params"])]  # noqa: E731, E501
    s.upsert_relation(Relation("image:new.jpg", frames[0], "links_to", "media.hashes",
                               {"role": "looks_alike", "distance": 5}))
    [first] = said()
    assert "more" not in first["params"] and "same video" not in describe(first)
    s.upsert_relation(Relation("image:new.jpg", frames[1], "links_to", "media.hashes",
                               {"role": "looks_alike", "distance": 1}))
    [both] = said()
    assert both["id"] == first["id"]                # a verdict stays when a closer picture is found
    assert both["params"]["other"].endswith("00:00:04.100") and both["params"]["more"] == 1
    assert "(distance 1 of 64), and so does 1 more of the same video." in describe(both)
    assert "같은 동영상의 다른 장면 1개도 비슷함" in describe(both, "ko")
    s.upsert_relation(Relation("image:valid.jpg", frames[0], "links_to", "media.hashes",
                               {"role": "looks_alike", "distance": 0}))
    assert len(said()) == 2                         # another picture is another finding
