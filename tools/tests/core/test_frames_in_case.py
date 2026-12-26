"""Frames of a video are pictures of the case: they can be analysed and previewed (contracts M3, M4)."""
from __future__ import annotations

import os
import shutil
import time
from pathlib import Path

import pytest

from osint_os.api import create_case, import_case
from osint_os.core.entities import Entity, Evidence
from osint_os.studio import thumbs

VIDEO = Path(__file__).parents[1] / "modules" / "media" / "fixtures" / "scenes.mp4"


async def drain(gen):
    return [ev async for ev in gen]


def frame(case, **attrs):
    return {"id": "image:x", "type": "image", "attrs": attrs}


@pytest.mark.skipif(not (shutil.which("ffmpeg") and shutil.which("bwrap")), reason="needs ffmpeg and bwrap")
async def test_frames_go_on(tmp_path, monkeypatch):
    monkeypatch.setenv("OSINT_CASES_DIR", str(tmp_path / "cases"))
    video = tmp_path / "scenes.mp4"
    shutil.copy(VIDEO, video)
    with create_case("frames") as case:
        await drain(case.run(str(video), modules=["media.frames"], allow_local_files=True))
        frames = [e for e in case.entities(type="image") if e["attrs"].get("role") == "video_frame"]
        assert len(frames) >= 3 and all(case.frame_path(e) for e in frames)
        one = next(e for e in frames if e["attrs"].get("dhash"))
        assert set(case.store.picture_hashes()) >= {one["id"]}
        evs = await drain(case.pivot(one["id"], modules=["media.hashes"], allow_local_files=True))
        assert not [ev for ev in evs if ev.kind == "module_error"]
        assert "path" not in case.entity(one["id"])["attrs"]
        evs = await drain(case.pivot(one["id"], modules=["media.hashes"]))      # the AI: no local files
        assert [ev for ev in evs if ev.kind == "module_error"]

        copy = tmp_path / "copy.jpg"
        shutil.copy(case.frame_path(one), copy)
        await drain(case.run(str(copy), modules=["media.hashes"], allow_local_files=True))
        alike = [r for r in case.relations() if r["attrs"].get("role") == "looks_alike"]
        assert any({r["src"], r["dst"]} == {one["id"], "image:copy.jpg"} for r in alike)

        # attributes alone (an imported case, a module) open nothing: the evidence must say the same
        sha = one["attrs"]["evidence"]
        assert case.frame_path(frame(case, evidence=sha)) is None
        assert case.frame_path(frame(case, evidence="../../etc/passwd")) is None
        assert case.frame_path({**one, "type": "file"}) is None


@pytest.mark.skipif(not all(map(shutil.which, ("ffmpeg", "bwrap", "exiftool"))), reason="needs the tools")
async def test_a_frame_keeps_its_picture(tmp_path, monkeypatch):
    """media.exif, media.signature and others write ``evidence`` too: all default modules, twice."""
    monkeypatch.setenv("OSINT_CASES_DIR", str(tmp_path / "cases"))
    video = tmp_path / "scenes.mp4"
    shutil.copy(VIDEO, video)
    with create_case("frames") as case:
        await drain(case.run(str(video), modules=["media.frames"], allow_local_files=True))
        one = next(e for e in case.entities(type="image") if e["attrs"].get("role") == "video_frame")
        before = case.frame_path(one)
        assert before is not None
        for _ in range(2):
            evs = await drain(case.pivot(one["id"], allow_local_files=True))
            assert {ev.module for ev in evs if ev.module} >= {"media.exif", "media.hashes"}
            assert not [ev for ev in evs if ev.kind == "module_error" and ev.data.get("code") == "bad_input"]
            now = case.entity(one["id"])
            assert now["attrs"]["evidence"] != before.name          # another module did write it
            assert case.frame_path(now) == before
            png = await thumbs.Thumbnails().get(before.parent, str(before))
            assert png.startswith(b"\x89PNG")
        if shutil.which("tesseract"):
            evs = await drain(case.pivot(one["id"], modules=["media.ocr"], allow_local_files=True))
            assert not [ev for ev in evs if ev.kind == "module_error"]


async def test_only_a_picture_of_media_frames_is_opened(tmp_path, monkeypatch):
    monkeypatch.setenv("OSINT_CASES_DIR", str(tmp_path / "cases"))
    jpeg = b"\xff\xd8\xff\xe0 picture"
    with create_case("forged") as case:
        def item(name, data, module="media.frames", type_="image/jpeg"):
            e = Entity("image", name, attrs={"role": "video_frame", "evidence": "../../../../etc/passwd"})
            case.store.upsert_entity(e)
            sha, size = case.files.put(data)
            case.store.add_evidence(Evidence(sha, module, "", type_, size, entity_ids=[e.id]))
            return case.entity(e.id), case.files.path_for(sha)
        good, path = item("good", jpeg)
        assert case.frame_path(good) == path
        assert case.frame_path({**good, "attrs": {**good["attrs"], "path": "/etc/passwd"}}) is None
        assert case.frame_path(item("module", jpeg + b"1", module="media.exif")[0]) is None
        assert case.frame_path(item("type", jpeg + b"2", type_="text/html")[0]) is None
        assert case.frame_path(item("content", b"<svg/>")[0]) is None
        link, path = item("link", jpeg + b"3")
        path.unlink()
        path.symlink_to("/etc/passwd")
        assert case.frame_path(link) is None
        path.unlink()
        assert case.frame_path(link) is None


@pytest.mark.skipif(not (shutil.which("ffmpeg") and shutil.which("bwrap")), reason="needs ffmpeg and bwrap")
async def test_a_picture_made_here_comes_before_one_of_the_sender(tmp_path, monkeypatch):
    """The sender dates a forged picture into the far future; once media.frames ran here it is not used."""
    monkeypatch.setenv("OSINT_CASES_DIR", str(tmp_path / "cases"))
    video = tmp_path / "scenes.mp4"
    shutil.copy(VIDEO, video)
    forged = b"\xff\xd8\xff\xe0 forged"
    with create_case("src") as case:
        await drain(case.run(str(video), modules=["media.frames"], allow_local_files=True))
        frames = [e for e in case.entities(type="image") if e["attrs"].get("role") == "video_frame"]
        one, two = frames[0]["id"], frames[1]["id"]
        real = {i: case.frame_path(case.entity(i)).name for i in (one, two)}
        sha, size = case.files.put(forged)
        case.store.add_evidence(Evidence(sha, "media.frames", "", "image/jpeg", size,
                                         retrieved_at=253402300000.0, entity_ids=[one, "file:scenes.mp4"]))
        with case.store.tx() as c:          # the true picture of one frame at another
            c.execute("INSERT INTO evidence_links VALUES (?, ?)", (real[two], one))
        out = case.export(tmp_path / "a.tar.zst")
    with import_case(out, name="copy", actor="cli") as case:
        assert all(ev["note"].startswith("imported:") for ev in case.evidence())
        assert case.frame_path(case.entity(one)).name == sha            # nothing else is known yet
        await drain(case.run(str(video), modules=["media.frames"], allow_local_files=True))
        ours = [e for e in case.entities(type="image") if e["attrs"].get("role") == "video_frame"]
        assert {e["id"]: case.frame_path(e).name for e in ours if e["id"] in real} == real
        assert not any(ev["note"].startswith("imported:") for ev in case.evidence() if ev["sha256"] != sha)
        said = next(f for f in case.findings() if f["kind"] == "video_frames")
        assert sha not in said["evidence"] and real[one] in said["evidence"]
        await drain(case.pivot(one, modules=["media.hashes"], allow_local_files=True))
        assert case.entity(one)["attrs"]["sha256"] == real[one]
        assert case.verify_evidence() == []
    # a case that an older version has imported has no marks: only what is dated since then is ours
    with create_case("old") as case:
        case.store.set_settings({"imported": {"at": time.time() - 100, "sha256": "a" * 64}})
        is_sent = case.sent_evidence()
        assert [is_sent({"note": "x", "retrieved_at": time.time() + d}) for d in (-200, -50, 10_000)] == [
            True, False, True]


def test_a_picture_replaced_on_disk_is_not_shown(tmp_path, monkeypatch):
    monkeypatch.setenv("OSINT_CASES_DIR", str(tmp_path / "cases"))
    data = b"\xff\xd8\xff\xe0 picture one"
    with create_case("disk") as case:
        e = Entity("image", "v @ 1", attrs={"role": "video_frame"})
        case.store.upsert_entity(e)
        sha, size = case.files.put(data)
        case.store.add_evidence(Evidence(sha, "media.frames", "", "image/jpeg", size, entity_ids=[e.id]))
        path = case.frame_path(case.entity(e.id))
        assert path is not None and case.frame_path(case.entity(e.id)) == path
        was = path.stat()
        time.sleep(0.05)                                # the clock of the file system ticks slowly
        path.write_bytes(data[:-3] + b"two")            # same length, same time of change
        os.utime(path, ns=(was.st_atime_ns, was.st_mtime_ns))
        assert case.frame_path(case.entity(e.id)) is None
        path.write_bytes(data)
        assert case.frame_path(case.entity(e.id)) == path
