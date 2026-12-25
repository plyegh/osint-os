"""Frames of a video are pictures of the case: they can be analysed and previewed (contracts M3, M4)."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from osint_os.api import create_case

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
