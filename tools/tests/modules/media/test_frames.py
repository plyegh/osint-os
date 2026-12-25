"""media.frames, and pictures that look alike (media.hashes)."""
# ruff: noqa: E501 - lines of ffmpeg
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from conftest import FakeContext, run_module
from real_tools import RealContext, need

from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules.media import _picture as pic
from osint_os.modules.media import frames
from osint_os.modules.media.frames import Frames, choose, container, split_jpegs, time_code, times, track
from osint_os.modules.media.hashes import FileHashes

FIXTURES = Path(__file__).parent / "fixtures"


def item(path: Path, type_: str = "file") -> Entity:
    return Entity(type_, path.name, attrs={"path": str(path)})


def test_container_goes_by_content():
    ts = b"\x47" + b"\0" * 187
    for head, want in ((b"\0\0\0\x18ftypisom", "mov"), (b"\0\0\0\x18ftypM4A ", None),
                       (b"\0\0\0\x18ftypheic", None), (b"\x1aE\xdf\xa3" + b"\0" * 20, "matroska"),
                       (b"RIFF\0\0\0\0AVI ", "avi"), (ts * 3, "mpegts"),
                       ((b"\0\0\0\0" + ts) * 3, "mpegts"), (b"#EXTM3U\nfile:///etc/passwd", None),
                       (b"ffconcat version 1.0", None), (b"", None), (b"\0" * 400, None), (b"%PDF", None)):
        assert container(head[:400]) == want, head[:16]


def test_times_and_codes():
    assert time_code(3723.4567) == "01:02:03.457" and time_code(-1) == "00:00:00.000"
    line = b"frame:%-4d pts:%-7d pts_time:%s\nosint=1\n"
    log = b"".join(line % (i, i * 10, t) for i, t in enumerate((b"0", b"1.5", b"NOPTS", b"nan", b"2.25", b"1e+06")))
    assert times(log, 9) == [0.0, 1.5, 0.0, 0.0, 2.25, 1e6] and times(log, 2) == [0.0, 1.5] and times(b"", 5) == []
    for foreign in (b"[Parsed_showinfo_3 @ 0x5] n: 0 pts: 0 pts_time:99 \n", line % (0, 0, b"99"), b"title\n"):
        assert times(line % (0, 0, b"1") + foreign + log, 9) == [1.0]      # read up to what is not ours


def test_track():
    head = b"#tb 0: 1/1000\n#media_type 0: video\n#codec_id 0: h264\n#dimensions 0: 320x180\n#sar 0: 1/1\n"
    listing = head + b"0,  -200,  0,  100,  2594, 0x6389a19e\n0,  0,  5900,  100,  12, 0x0, F=0x0\n"
    assert track(listing) == {"width": 320, "height": 180, "codec": "h264", "duration": 6.0}
    assert track(head)["duration"] is None
    for bad in (b"", b"  Stream #0:0: Video: h264, 320x180", head.replace(b"1/1000", b"1/0"), head[:14]):
        assert track(bad) is None


def test_choose():
    size = frames.SIDE ** 2
    dark, light = bytes(size), b"\xff" * size
    at = [float(i) for i in range(100)]
    assert choose([dark] * 3, at, 12) == [0, 1, 2]
    assert choose([dark] * 100, at, 4) == [0, 25, 49, 74]
    assert choose([dark] * 37 + [light] * 63, at, 2) == [0, 37]
    got = choose([dark] * 37 + [light] * 20 + [dark] * 43, at, 12)
    assert {0, 37, 57} <= set(got) and len(got) == 12 == len(set(got))
    assert len(choose([dark, light] * 50, at, 40)) == 40     # flickering: not every sample is a new scene
    assert choose([dark] * 50, [0.0] * 50, 5) == [0, 1, 2, 3, 4]        # a video without times
    assert len(choose([dark] * 50, [float(-i) for i in range(50)], 5)) == 5


def test_split_jpegs():
    one = b"\xff\xd8\xff\xe0abc\xff\xd9"
    assert split_jpegs(one * 3 + one[:-1]) == [one] * 3 and split_jpegs(b"junk") == []


async def test_not_a_video_is_no_error(tmp_path):
    for data in (b"", b"%PDF-1.7", b"#EXTM3U\n/etc/passwd\n"):
        p = tmp_path / "a.mp4"
        p.write_bytes(data)
        r = await run_module(Frames, FakeContext(Frames), item(p))
        assert [x.code for x in r.findings] == ["video_unsupported"]


async def test_formats_are_limited(tmp_path):
    p = tmp_path / "a.mp4"
    p.write_bytes(b"\0\0\0\x18ftypisom")
    ctx = FakeContext(Frames)
    ctx.bins["ffmpeg"] = BinResult(1, b"", b"moov atom not found")
    with pytest.raises(ModuleError, match="no readable video track"):
        await run_module(Frames, ctx, item(p))
    call = ctx.bin_calls[0]
    argv = call["argv"][:call["argv"].index("-i")]
    assert call["network"] is False and argv[argv.index("-f") + 1] == "mov"
    assert argv[argv.index("-protocol_whitelist") + 1] == "file,pipe" and "hls" not in " ".join(argv)
    assert argv[argv.index("-codec_whitelist") + 1] == frames.DECODERS and "-max_pixels" in argv
    ctx.bins["ffmpeg"] = BinResult(0, b"#tb 0: 1/25\n#codec_id 0: h264\n#dimensions 0: 65535x65535\n", b"")
    with pytest.raises(ModuleError, match="too large"):
        await run_module(Frames, ctx, item(p))


async def test_real_video():
    need("ffmpeg")
    ctx = RealContext(Frames, settings={"modules": {"media.frames": {"frames": 5}}})
    r = await run_module(Frames, ctx, item(FIXTURES / "scenes.mp4"))
    video = r.get("file", "scenes.mp4").attrs
    assert video["video"] == {"width": 320, "height": 180, "codec": "h264", "duration": 6.0}
    assert video["frame_count"] == 5 and ctx.evidence[video["frames_overview"]].startswith(b"\xff\xd8\xff")
    secs = [e.attrs["seconds"] for e in r.entities if e.type == "image"]
    assert secs == sorted(secs) and secs[0] == 0.0
    assert any(2.0 <= s <= 2.2 for s in secs) and any(4.0 <= s <= 4.2 for s in secs)       # the two cuts
    for e in r.entities:
        if e.type == "image":
            assert e.value == f"scenes.mp4 @ {e.attrs['time_code']}" and e.attrs["role"] == "video_frame"
            assert ctx.evidence[e.attrs["evidence"]].startswith(b"\xff\xd8\xff")
            assert (e.id, "file:scenes.mp4") in r.rels("derived_from")
    assert not r.rels("links_to")       # frames of one video are not compared with each other


async def test_what_a_file_says_about_itself_does_not_count(tmp_path):
    """Titles and languages with line breaks that look like lines of ffmpeg."""
    need("ffmpeg")
    fake = "und), x: Video: mpeg4, 9999x9999\n  Duration: 99:00:00.00\n  Stream #0:0: Video: vp9, 7777x7777\n"
    fake += "".join(f"[Parsed_showinfo_3 @ 0x1] n:{i:4d} pts: 0 pts_time:{i * 3600 + 60} \n" for i in range(60))
    fake += "".join(f"frame:{i}    pts:0    pts_time:{i * 3600 + 60}\nosint=1\n" for i in range(60))
    fake += "#dimensions 0: 7777x7777\n#tb 0: 9/1\n0, 0, 999999, 1, 1, 0x0\n"
    p = tmp_path / "x.mkv"
    subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-i", str(FIXTURES / "scenes.mp4"), "-c", "copy",
                    "-metadata", f"title={fake}", "-metadata:s:v:0", f"language={fake}",
                    "-metadata:s:v:0", f"osint={fake}", str(p)], check=True)
    assert p.read_bytes().count(b"pts_time:3660") >= 2
    ctx = RealContext(Frames, settings={"modules": {"media.frames": {"frames": 5}}})
    r = await run_module(Frames, ctx, item(p))
    video = r.get("file", "x.mkv").attrs
    assert video["video"] == {"width": 320, "height": 180, "codec": "h264", "duration": 6.0}
    assert len(video["frame_times"]) == 5 and all(t < "00:00:06" for t in video["frame_times"])


async def test_real_hostile_videos(tmp_path):
    need("ffmpeg")
    good = (FIXTURES / "scenes.mp4").read_bytes()
    wide = bytearray(good)
    i = wide.find(b"avc1", wide.find(b"stsd"))
    wide[i + 28:i + 32] = b"\xff\xff\xff\xff"
    for name, data in {"cut.mp4": good[:len(good) // 2], "noise.mp4": good[:40] + os.urandom(20_000),
                       "noise.mkv": b"\x1aE\xdf\xa3" + os.urandom(5000)}.items():
        p = tmp_path / name
        p.write_bytes(data)
        with pytest.raises(ModuleError) as e:
            await run_module(Frames, RealContext(Frames), item(p))
        assert e.value.code == "bad_input", name
    p = tmp_path / "wide.mp4"
    p.write_bytes(wide)
    try:        # the size in the container is not believed; the one of the stream itself may still be good
        r = await run_module(Frames, RealContext(Frames), item(p))
        assert r.get("file", "wide.mp4").attrs["video"]["width"] == 320
    except ModuleError as e:
        assert e.code == "bad_input"
    p = tmp_path / "clip.txt"
    p.write_bytes(good)                 # the name does not matter
    r = await run_module(Frames, RealContext(Frames), item(p))
    assert r.get("file", "clip.txt").attrs["frame_count"] == 12


# ---------------------------------------------------------------- looks alike
def test_dhash():
    ramp = bytes(range(0, 252, 28)) * 8
    assert pic.dhash(b"\x80" * 72) is None and pic.dhash(ramp) is None and pic.dhash(b"") is None
    zigzag = bytes([0, 200, 10, 150, 90, 220, 30, 100, 60]) * 8
    h = pic.dhash(zigzag)
    assert h == pic.dhash(bytes(b + 9 for b in zigzag)) and len(h) == 16
    assert pic.distance("0" * 16, "f" * 16) == 64 and pic.distance(h, h) == 0


async def test_alike_links():
    e = Entity("image", "b.jpg")
    known = {"image:a.jpg": "00000000000000ff", "image:b.jpg": "0" * 16, "image:c.jpg": "000000000000003f",
             "image:v.mp4 @ 00:00:01.000": "0" * 16}
    out = list(pic.alike(e, "0" * 16, known, "media.hashes", skip="image:v.mp4 @ "))
    assert [(r.src, r.dst, r.kind, r.attrs) for r in out[::2]] == [
        ("image:b.jpg", "image:c.jpg", "links_to", {"role": "looks_alike", "distance": 6})]
    assert "looks alike" in out[1].message and "same" not in out[1].message
    # one relation for the pair, whichever comes second
    back = next(pic.alike(Entity("image", "c.jpg"), known["image:c.jpg"], {"image:b.jpg": "0" * 16}, "x"))
    assert (back.src, back.dst) == (out[0].src, out[0].dst)
    ctx = FakeContext(FileHashes, settings={
        "picture_hashes": lambda: {"image:a": "0" * 16, "image:b": 5, "x": "zz"}})
    assert pic.known_pictures(ctx) == {"image:a": "0" * 16}
    assert pic.known_pictures(FakeContext(FileHashes)) == {}


async def test_real_pictures_look_alike(tmp_path):
    need("ffmpeg")
    ctx = RealContext(Frames, settings={"modules": {"media.frames": {"frames": 3}}})
    r = await run_module(Frames, ctx, item(FIXTURES / "scenes.mp4"))
    shots = [e for e in r.entities if e.type == "image" and e.attrs.get("dhash")]
    shot = shots[0]
    p = tmp_path / "copy.jpg"
    p.write_bytes(ctx.evidence[shot.attrs["evidence"]])
    settings = {"picture_hashes": {e.id: e.attrs["dhash"] for e in shots}}
    found = [f async for f in FileHashes().run(RealContext(FileHashes, settings=settings), item(p, "image"))]
    links = [f for f in found if getattr(f, "kind", "") == "links_to"]
    assert [f.attrs["role"] for f in links] == ["looks_alike"] and shot.id in (links[0].src, links[0].dst)
