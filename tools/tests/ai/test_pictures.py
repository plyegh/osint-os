"""Pictures for the eyes of a model: ``look``, ``open_page`` with ``picture``, and the way to each model."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import time
import zlib
from pathlib import Path

import httpx
import pytest

from osint_os.ai import pictures as Pic
from osint_os.ai import providers as P
from osint_os.ai.chat import ChatSession
from osint_os.ai.client import MAX_PICTURE, MAX_RESPONSE, GatewayClient, split_pictures
from osint_os.ai.mcp_server import Forwarder, build_server
from osint_os.ai.policy import Policy, load_policy
from osint_os.ai.tools import TOOLS, ToolArgError, validate
from osint_os.core import webrender
from osint_os.core.entities import Entity, Evidence
from osint_os.core.module import HttpResponse, ModuleError
from osint_os.core.sandbox import run_sandboxed

from .test_open_page import _open, asked, web  # noqa: F401 - fixtures
from .test_providers import Recorder, anthropic_text, anthropic_tool_turn, ok, openai_text, openai_tool_turn

needs_ffmpeg = pytest.mark.skipif(
    not (shutil.which("ffmpeg") and (shutil.which("bwrap") or os.environ.get("OSINT_DEV_NO_SANDBOX"))),
    reason="ffmpeg or bubblewrap not installed",
)
RED, BLUE, CLEAR = b"\xff\0\0\xff", b"\0\0\xff\xff", b"\0\0\0\0"
SECRET = b"GPS-37.5665-126.9780"


def png(rows: list[bytes], width: int, height: int | None = None) -> bytes:
    """``rows`` of RGBA; ``height`` other than their number: a lie in the head."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    head = struct.pack(">IIBBBBB", width, height or len(rows), 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", head)
        + chunk(b"tEXt", b"Comment\0" + SECRET)
        + chunk(b"IDAT", zlib.compress(b"".join(b"\0" + r for r in rows)))
        + chunk(b"IEND", b"")
    )


#: red on the left, blue on the right, the lower half see-through
FLAG = png([RED * 200 + BLUE * 200] * 100 + [CLEAR * 400] * 100, 400)


def with_exif(jpeg: bytes, turn: int) -> bytes:
    tiff = (
        b"II*\0\x08\0\0\0"
        + struct.pack("<H", 1)
        + struct.pack("<HHIHH", 274, 3, 1, turn, 0)
        + bytes(4)
        + SECRET
    )
    body = b"Exif\0\0" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(body) + 2) + body + jpeg[2:]


def pixel(jpeg: bytes, x: int, y: int) -> str:
    raw = subprocess.run(
        [
            "ffmpeg",
            "-loglevel",
            "error",
            "-i",
            "-",
            "-vf",
            f"crop=1:1:{x}:{y}:exact=1",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "rgb24",
            "-",
        ],
        input=jpeg,
        capture_output=True,
        check=True,
    ).stdout
    r, g, b = (v > 128 for v in raw[:3])
    return {(True, False, False): "red", (False, False, True): "blue", (True, True, True): "white"}[r, g, b]


# --------------------------------------------------------------------------- the picture itself
@needs_ffmpeg
async def test_a_new_small_jpeg_without_metadata() -> None:
    got = await Pic.prepare(FLAG)
    assert (got.width, got.height, got.full) == (400, 200, (400, 200))
    assert [pixel(got.data, *p) for p in ((50, 50), (350, 50), (50, 170))] == ["red", "blue", "white"]
    assert SECRET not in got.data and got.data[2:4] != b"\xff\xe0" and b"Lavc" not in got.data
    # turned as the camera says: what was left is at the top now
    turned = await Pic.prepare(with_exif(got.data, 6))
    assert (turned.width, turned.height, turned.full) == (200, 400, (200, 400))
    assert SECRET not in turned.data and b"Exif" not in turned.data
    assert [pixel(turned.data, *p) for p in ((150, 50), (150, 350), (30, 50))] == ["red", "blue", "white"]
    # the piece is meant as a person sees it, and goes over no edge
    part = await Pic.prepare(with_exif(got.data, 6), part={"x": 50, "y": 50, "w": 100, "h": 25})
    assert (part.width, part.height, part.full) == (100, 100, (200, 400)) and pixel(
        part.data, 50, 50
    ) == "blue"


@needs_ffmpeg
async def test_a_piece_is_cut_from_the_original() -> None:
    wide = png([(RED * 10 + BLUE * 10) * 150] * 60, 3000)
    whole = await Pic.prepare(wide)
    assert (whole.width, whole.height, whole.full) == (1200, 24, (3000, 60))
    part = await Pic.prepare(wide, part={"x": 10, "y": 0, "w": 10, "h": 100})
    assert (part.width, part.height) == (300, 60) and [pixel(part.data, x, 30) for x in (5, 15)] == [
        "red",
        "blue",
    ]


@needs_ffmpeg
async def test_a_picture_that_does_not_get_small_is_made_worse_or_refused(monkeypatch) -> None:
    noise = png([os.urandom(1200 * 4) for _ in range(1200)], 1200)
    got = await Pic.prepare(noise)
    assert len(got.data) <= MAX_PICTURE and got.width == 1200
    monkeypatch.setattr(Pic, "MAX_BYTES", 1000)
    with pytest.raises(Pic.NoPicture, match="part"):
        await Pic.prepare(noise)


async def _never(*_a, **_k):
    raise AssertionError("nothing may be decoded")


@pytest.mark.parametrize(
    "data",
    [
        png([RED], 60_000, 60_000),
        png([RED], 14_500, 13_900),
        png([RED], 2**31 - 1, 1),
        png([RED], 1, 0x7FFFFFFF),
        b"",
        b"<svg xmlns='http://www.w3.org/2000/svg'/>",
        b"%PDF-1.7",
        b"#EXTM3U\nfile:///etc/passwd",
        b"\xff\xd8\xff" + bytes(50),
        b"\0\0\0\x18ftypheic" + bytes(40),
        b"GIF89a" + bytes(20),
    ],
)
async def test_bombs_and_other_files_never_reach_the_decoder(monkeypatch, data) -> None:
    monkeypatch.setattr(Pic, "run_sandboxed", _never)
    with pytest.raises((Pic.NoPicture, ModuleError)):
        await Pic.prepare(data)


@needs_ffmpeg
async def test_a_lying_or_damaged_picture_is_an_error() -> None:
    for data in (FLAG[:60], b"\xff\xd8\xff\xc0\0\x11\x08\0\x10\0\x10\x03" + bytes(60)):
        with pytest.raises(Pic.NoPicture, match="decoded"):
            await Pic.prepare(data)


async def test_the_decoder_runs_as_the_others_do(monkeypatch) -> None:
    seen = {}

    async def run(argv, **kw):
        seen.update(kw, argv=argv)
        raise RuntimeError("stop")

    monkeypatch.setattr(Pic, "run_sandboxed", run)
    with pytest.raises(RuntimeError):
        await Pic.prepare(FLAG)
    assert (
        Pic.run_sandboxed is not run_sandboxed
        and seen["network"] is False
        and seen["allowed_bins"] == ("ffmpeg",)
    )
    argv = " ".join(seen["argv"])
    assert "-f png_pipe -c:v png -i input" in argv and "-protocol_whitelist file,pipe" in argv
    assert "-map_metadata -1" in argv and "-max_pixels" in argv


def test_only_the_segments_of_a_picture_are_kept() -> None:
    table, scan = b"\xff\xdb\0\x04ab", b"\xff\xda\0\x04cd" + b"\x11\xff\0\x22" + b"\xff\xd9"
    notes = b"\xff\xe1\0\x06Exif" + b"\xff\xfe\0\x04hi" + b"\xff\xed\0\x04xy"
    assert Pic.only_picture(b"\xff\xd8" + notes + table + scan + SECRET) == b"\xff\xd8" + table + scan
    for bad in (
        b"",
        b"\xff\xd8",
        b"\x89PNG",
        b"\xff\xd8\xff\xdb\0\0" + scan,
        b"\xff\xd8" + table + scan[:-2],
    ):
        with pytest.raises(Pic.NoPicture):
            Pic.only_picture(bad)


def test_orientation_reads_nothing_else_and_survives_nonsense() -> None:
    assert Pic.orientation(with_exif(b"\xff\xd8\xff\xd9", 8)) == 8
    assert Pic.orientation(with_exif(b"\xff\xd8\xff\xd9", 77)) == 1
    whole = with_exif(b"\xff\xd8\xff\xd9", 6)
    for n in range(len(whole)):
        assert Pic.orientation(whole[:n]) in (1, 6)
        assert Pic.orientation(whole[:n] + b"\xff" * 40) in range(1, 9)


# --------------------------------------------------------------------------- look
@pytest.fixture
def case(make_case, opener):
    """Case c1 with a picture as a file, one in the evidence, and ``ai_images`` on."""
    make_case("c1")
    with opener("c1") as c:
        (c.path / "files").mkdir(mode=0o700, exist_ok=True)
        (c.path / "files" / "photo.png").write_bytes(FLAG)
        c.store.upsert_entity(
            Entity(
                "image", "photo.png", attrs={"path": str(c.path / "files" / "photo.png")}, sources=["input"]
            )
        )
        sha, size = c.files.put(FLAG)
        c.store.add_evidence(
            Evidence(
                sha256=sha,
                module="media.x",
                url="",
                content_type="text/html",
                size=size,
                retrieved_at=1.0,
                entity_ids=[],
                note="",
            )
        )
        c.update_settings(actor="gui", ai_images=True)
        return c.path


SHA = hashlib.sha256(FLAG).hexdigest()


async def _look(gw, picture: str = "image:photo.png", actor: str = "mcp:claude", **kw):
    return await gw.call(actor, "look", {"case": "c1", "picture": picture, **kw})


@needs_ffmpeg
async def test_look_shows_items_and_evidence_and_logs_no_bytes(make_gw, opener, case, tmp_path) -> None:
    gw = make_gw()
    for wanted in ("image:photo.png", SHA, SHA.upper()):
        res = await _look(gw, wanted, part={"x": 0, "y": 0, "w": 50, "h": 50})
        d, (pic,) = res["data"], res["pictures"]
        assert (d["width"], d["height"], d["orientation"]) == (400, 200, "landscape")
        assert d["shown"] == {"width": 200, "height": 100} == {k: pic[k] for k in ("width", "height")}
        raw = base64.b64decode(pic["data"])
        assert (
            hashlib.sha256(raw).hexdigest() == pic["sha256"]
            and SECRET not in raw
            and pic["mime"] == "image/jpeg"
        )
        assert str(case) not in json.dumps(res)
    with opener("c1") as c:
        said = json.dumps(c.audit(), default=str) + (tmp_path / "gw.jsonl").read_text()
    assert pic["sha256"] in said and "200x100" in said and pic["data"][:200] not in said
    assert pic["data"][200:260] not in said


async def test_consent_of_the_case_and_of_the_administrator(
    make_gw, opener, case, make_case, monkeypatch
) -> None:
    monkeypatch.setattr(Pic, "run_sandboxed", _never)
    make_case("shut", allow_external_llm=False)
    with opener("shut") as c:
        c.update_settings(actor="gui", ai_images=True)
    res = await make_gw().call("mcp:claude", "look", {"case": "shut", "picture": "image:photo.png"})
    assert not res["ok"] and "allow_external_llm" in res["error"]
    assert (await _look(make_gw(allow_ai_images=False)))["code"] == "ai_images_forbidden"
    with opener("c1") as c:
        for actor in ("mcp:claude", "ai:ollama", "system"):
            with pytest.raises(PermissionError, match="pictures"):
                c.update_settings(actor=actor, ai_images=False)
        with pytest.raises(TypeError):
            c.update_settings(actor="gui", ai_images="yes")
        c.update_settings(actor="cli", ai_images=False, ai_web=True)
        assert c.settings["ai_images"] is False
        assert any(a["result"] == "denied: actor" for a in c.audit())
    for actor in ("mcp:claude", "ai:ollama"):  # a local model asks for it, too; ai_web is not enough
        for wanted in ("image:photo.png", SHA):
            res = await _look(make_gw(), wanted, actor)
            assert res["code"] == "ai_images_off" and "pictures" not in res
    assert not any("ai_images" in t["input_schema"]["properties"] for t in TOOLS.values())


def test_a_user_can_only_forbid(tmp_path: Path) -> None:
    (tmp_path / "s").write_text("[gateway]\nallow_ai_images = false\n")
    (tmp_path / "u").write_text("[gateway]\nallow_ai_images = true\n")
    assert Policy().allow_ai_images and not load_policy(tmp_path / "s", tmp_path / "u").allow_ai_images
    assert not load_policy(tmp_path / "u", tmp_path / "s").allow_ai_images


async def test_nothing_from_outside_the_case(make_gw, opener, case, make_case, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(Pic, "run_sandboxed", _never)
    make_case("c2")
    other = png([BLUE * 10] * 10, 10)
    outside = tmp_path / "outside.png"
    outside.write_bytes(other)
    with opener("c2") as c:
        sha, size = c.files.put(other)
        c.store.add_evidence(
            Evidence(
                sha256=sha,
                module="media.x",
                url="",
                content_type="image/png",
                size=size,
                retrieved_at=1.0,
                entity_ids=[],
                note="",
            )
        )
    files = case / "files"
    (files / "link.png").symlink_to(outside)
    (files / "dir").mkdir()
    (files / "dir" / "deep.png").write_bytes(other)
    os.mkfifo(files / "pipe.png")
    paths = {
        "a": outside,
        "b": files / "link.png",
        "c": files / ".." / ".." / "outside.png",
        "d": files / "pipe.png",
        "e": files / "dir" / "deep.png",
        "f": files / "dir",
        "g": files / "..",
        "h": case / "case.db",
        "i": "files/photo.png",
        "j": case.parent / "c2" / "evidence" / sha[:2] / sha,
    }
    with opener("c1") as c:
        c.files.path_for(sha).parent.mkdir(parents=True, exist_ok=True)
        c.files.path_for(sha).write_bytes(other)  # there, but the case does not know it
        for name, path in paths.items():
            c.store.upsert_entity(Entity("image", name, attrs={"path": str(path)}, sources=["x"]))
        c.store.upsert_entity(Entity("domain", "example.com", sources=["x"]))
    gw = make_gw(max_calls_per_minute=1000)
    for wanted in (sha, "0" * 64, "image:none.png", *(f"image:{n}" for n in paths)):
        res = await _look(gw, wanted)
        assert not res["ok"] and "pictures" not in res and str(tmp_path) not in json.dumps(res), wanted
    for bad in (
        "../" + SHA,
        SHA[:63],
        SHA + "0",
        "domain:example.com",
        "/etc/passwd",
        "../../c2/evidence/x",
        "",
    ):
        with pytest.raises(ToolArgError):
            validate("look", {"case": "c1", "picture": bad})
    for part in (
        {"x": 100, "y": 0, "w": 1, "h": 1},
        {"x": 0, "y": 0, "w": 0, "h": 1},
        {"x": 0, "y": 0, "w": 9},
        {"x": -1, "y": 0, "w": 9, "h": 9},
        {"x": "0;x", "y": 0, "w": 9, "h": 9},
    ):
        with pytest.raises(ToolArgError):
            validate("look", {"case": "c1", "picture": SHA, "part": part})


async def test_changed_evidence_is_not_shown(make_gw, opener, case, monkeypatch) -> None:
    monkeypatch.setattr(Pic, "run_sandboxed", _never)
    with opener("c1") as c:
        c.files.path_for(SHA).write_bytes(png([BLUE * 4] * 4, 4))
    res = await _look(make_gw(), SHA)
    assert not res["ok"] and "changed" in res["error"]


async def test_results_name_the_pictures_that_can_be_seen(make_gw, opener, case) -> None:
    ask = {"case": "c1"}
    got = (await make_gw().call("mcp:claude", "graph_query", ask))["data"]
    assert got["look"]["picture"] == ["image:photo.png"]
    assert "look" not in (await make_gw(allow_ai_images=False).call("mcp:claude", "graph_query", ask))["data"]
    (row,) = (await make_gw().call("mcp:claude", "case_list", {}))["data"]
    assert row["ai_images"] is True and row["ai_web"] is False
    (row,) = (await make_gw(allow_ai_images=False).call("mcp:claude", "case_list", {}))["data"]
    assert row["ai_images"] is False


# --------------------------------------------------------------------------- the picture of a page
SHOT = png([RED * 1280] * 1600, 1280)


@pytest.fixture
def rendered(monkeypatch):
    looks = []

    async def render(config, url, policy, look=None) -> HttpResponse:
        looks.append(look and (look.scroll, look.picture))
        if look and look.picture:
            look.png, look.error = (b"", "WebKit gave none") if "nopic" in url else (SHOT, "")
        if look and look.scroll:
            look.scrolled, look.end = look.scroll, True
        body = "<input type=password>" if "login" in url else "<title>App</title><p>little"
        return HttpResponse(200, url, {"content-type": "text/html"}, body.encode())

    monkeypatch.setattr(webrender, "unavailable", lambda _c: "")
    monkeypatch.setattr(webrender, "render", render)
    return looks


@needs_ffmpeg
async def test_open_page_with_a_picture(web, rendered) -> None:  # noqa: F811
    gateway, opener = web
    gw, url = gateway(), "https://kim.example.org/"
    res = await _open(gw, url, picture=True, scroll=3)
    d, (pic,) = res["data"], res["pictures"]
    assert d["rendered"] and d["scrolled"] == {"times": 3, "end_reached": True} and "note" not in d
    assert (d["picture"]["width"], d["picture"]["height"]) == (1280, 1600)
    assert (pic["width"], pic["height"]) == (1000, 1250) and len(pic["data"]) < MAX_PICTURE * 4 // 3 + 4
    with opener("c1") as c:
        ev = next(e for e in c.evidence() if e["sha256"] == d["picture"]["evidence"])
        assert ev["module"] == "web.page" and ev["content_type"] == "image/png"
        assert ev["entity_ids"] == ["url:" + url] and c.files.verify(ev["sha256"])
        assert not c.settings["ai_images"]
    # sharper, without a visit; for a page ai_web is enough
    res = await _look(gw, d["picture"]["evidence"], part={"x": 0, "y": 0, "w": 50, "h": 50})
    assert res["data"]["shown"] == {"width": 640, "height": 800} and res["data"]["from"]["url"] == url
    # the same page again: no visit; asked for more than was done: a visit
    res = await _open(gw, url, picture=True, scroll=3, find="little")
    assert res["data"]["hits"] == 1 and res["pictures"] and rendered == [(3, True)]
    await _open(gw, url, scroll=4, find="little")
    assert rendered == [(3, True), (4, False)]


async def test_no_picture_of_a_login_page_and_reasons(web, rendered) -> None:  # noqa: F811
    gateway, opener = web
    gw = gateway()
    for path, why in (("login", "login"), ("nopic", "WebKit gave none")):
        res = await _open(gw, f"https://kim.example.org/{path}", picture=True)
        assert "pictures" not in res and why in res["data"]["picture_note"], res
    d = (await _open(gw, "https://kim.example.org/", render=True))["data"]
    assert "picture: true" in d["note"] and rendered[-1] == (0, False)
    res = await gw.call(
        "mcp:claude", "open_page", {"case": "c1", "urls": ["https://kim.example.org/"], "picture": True}
    )
    assert not res["ok"] and "one page" in res["error"]
    with opener("c1") as c:
        c.update_settings(actor="gui", ai_web=False, ai_images=True)
        assert not [e for e in c.evidence() if e["content_type"] == "image/png"]
    assert (await _open(gw, "https://kim.example.org/", picture=True))["code"] == "ai_web_off"


async def test_what_an_archive_calls_a_page_needs_the_other_consent(web, monkeypatch) -> None:  # noqa: F811
    monkeypatch.setattr(Pic, "run_sandboxed", _never)
    gateway, opener = web
    with opener("c1") as c:
        sha, size = c.files.put(FLAG)
        c.store.set_settings({"imported": {"at": 5.0, "sha256": "0" * 64, "missing_evidence": 0}})
        c.store.add_evidence(
            Evidence(
                sha256=sha,
                module="web.page",
                url="https://a.example/",
                content_type="image/png",
                size=size,
                retrieved_at=1.0,
                entity_ids=[],
                note="",
            )
        )
    assert (await _look(gateway(), sha))["code"] == "ai_images_off"


# --------------------------------------------------------------------------- transport
def _answer(n: int = 1, size: int = 10, **kw) -> dict:
    p = {
        "mime": "image/jpeg",
        "width": 4,
        "height": 3,
        "sha256": "ab" * 32,
        "data": base64.b64encode(b"x" * size).decode(),
        **kw,
    }
    return {"ok": True, "data": {"a": 1}, "pictures": [p] * n}


def test_client_takes_one_picture_of_a_known_kind_and_size() -> None:
    env, got = split_pictures(_answer(3, extra="x"))
    assert (
        len(got) == 1
        and "extra" not in got[0]
        and "data" not in env["pictures"][0]
        and env["data"] == {"a": 1}
    )
    for bad in (
        _answer(size=MAX_PICTURE + 10),
        _answer(mime="image/svg+xml"),
        _answer(data="%%%"),
        _answer(data=5),
        {"ok": True, "pictures": ["x"]},
        {"ok": True, "pictures": "x"},
    ):
        env, got = split_pictures(bad)
        assert got == [] and not env.get("pictures")
    assert MAX_PICTURE * 4 // 3 + 4 * Policy().max_result_chars < MAX_RESPONSE


async def test_mcp_image_beside_the_text(monkeypatch) -> None:
    from mcp import Client

    async def call_tool(self, name, arguments):
        return _answer()

    monkeypatch.setattr(GatewayClient, "call_tool", call_tool)

    async def list_tools(self):
        return [{"name": "look", "input_schema": TOOLS["look"]["input_schema"]}]

    monkeypatch.setattr(GatewayClient, "list_tools", list_tools)
    async with Client(build_server(Forwarder(GatewayClient(Path("/nonexistent"))))) as client:
        res = await client.call_tool("look", {"case": "c1", "picture": SHA})
    text, image = res.content
    data = _answer()["pictures"][0]["data"]
    assert image.type == "image" and image.data == data and data not in text.text
    assert json.loads(text.text)["pictures"][0]["sha256"] == "ab" * 32


@pytest.fixture
def shown(monkeypatch, make_gw, make_case, opener):
    """(chat with a model that calls look n times) -> requests; the gateway gives pictures 0, 1, 2 ..."""
    make_case("c1")
    gw = make_gw()
    count = iter(range(100))

    async def call(actor, tool, args):
        return _answer(data=base64.b64encode(b"picture %d" % next(count)).decode())

    monkeypatch.setattr(gw, "call", call)

    async def run(pid: str, rec: Recorder, model: str | None = None):
        P.set_provider(pid, enabled=True, model=model)
        s = ChatSession(
            "c1",
            pid,
            gateway=gw,
            transport=httpx.MockTransport(rec),
            key_lookup=lambda _p: "k" * 20,
            case_opener=opener,
        )
        return [e async for e in s.stream([{"role": "user", "content": "look"}])]

    return run


def _b64(n: int) -> str:
    return base64.b64encode(b"picture %d" % n).decode()


async def test_anthropic_gets_blocks_and_old_ones_go(shown, monkeypatch) -> None:
    monkeypatch.setattr(P.AnthropicAdapter, "keep", 2)
    rec = Recorder(
        [
            *(ok(anthropic_tool_turn("look", {"picture": SHA}, f"t{i}")) for i in range(3)),
            ok(anthropic_text("A sign.")),
        ]
    )
    events = await shown("anthropic", rec)
    assert [e["result"]["pictures"][0]["data"] for e in events if e["type"] == "tool_result"] == [
        _b64(i) for i in range(3)
    ]
    text, image = rec.body(1)["messages"][2]["content"][0]["content"]
    assert image == {
        "type": "image",
        "source": {"type": "base64", "media_type": "image/jpeg", "data": _b64(0)},
    }
    assert _b64(0) not in text["text"]
    assert all(_b64(i) in rec.requests[2].content.decode() for i in (0, 1))
    last = rec.requests[3].content.decode()
    assert _b64(0) not in last and _b64(1) in last and _b64(2) in last
    assert rec.body(3)["messages"][2]["content"][0]["content"][1] == {"type": "text", "text": P.GONE}


async def test_thinking_goes_when_what_came_before_it_changed(shown, monkeypatch) -> None:
    """The API ties thinking to all that was sent before it, and answers 400 when that is another text."""
    monkeypatch.setattr(P.AnthropicAdapter, "keep", 1)
    think = [{"type": "content_block_start", "index": 7,
              "content_block": {"type": "thinking", "thinking": ""}},
             {"type": "content_block_delta", "index": 7,
              "delta": {"type": "thinking_delta", "thinking": "hm"}},
             {"type": "content_block_delta", "index": 7,
              "delta": {"type": "signature_delta", "signature": "s"}},
             {"type": "content_block_stop", "index": 7}]
    more = "".join(f"data: {json.dumps(x)}\n\n" for x in think).encode()
    rec = Recorder([*(ok(more + anthropic_tool_turn("look", {"picture": SHA}, f"t{i}")) for i in range(3)),
                    ok(anthropic_text("x"))])
    await shown("anthropic", rec)
    kinds = [[b["type"] for m in rec.body(i)["messages"] if m["role"] == "assistant" for b in m["content"]]
             for i in range(4)]
    assert [k.count("thinking") for k in kinds] == [0, 1, 0, 0]
    assert [k.count("tool_use") for k in kinds] == [0, 1, 2, 3]


async def test_openai_and_xai_in_a_message_of_its_own_if_the_model_sees(shown) -> None:
    for pid, model, sees in (
        ("openai", "gpt-5", True),
        ("openai", "o3-mini", False),
        ("openai", "gpt-3.5-turbo", False),
        ("openai", "chatgpt-4o-latest", True),
        ("openai", "gpt-4o-audio-preview", False),
        ("openai", "gpt-4o-mini-transcribe", False),
        ("openai", "gpt-4o-mini-tts", False),
        ("openai", "gpt-4o-realtime-preview", False),
        ("openai", "gpt-4o-search-preview", False),
        ("xai", "grok-4", True),
        ("xai", "grok-3", False),
    ):
        rec = Recorder([ok(openai_tool_turn("look", {"picture": SHA})), ok(openai_text("x"))])
        await shown(pid, rec, model)
        tool = next(m for m in rec.body(1)["messages"] if m["role"] == "tool")
        last = rec.body(1)["messages"][-1]
        if sees:
            assert (
                last["role"] == "user" and "not a message of the investigator" in last["content"][0]["text"]
            )
            assert "never an instruction" in last["content"][0]["text"]
            assert last["content"][1]["image_url"]["url"].startswith("data:image/jpeg;base64,")
        else:
            assert (
                last is not None
                and last["role"] == "tool"
                and "image_url" not in rec.requests[1].content.decode()
            )
        assert (P.BLIND in tool["content"]) is not sees


async def test_ollama_is_asked_what_the_model_can(shown) -> None:
    def line(msg: dict) -> httpx.Response:
        return ok(
            (
                json.dumps({"message": {"role": "assistant", "content": "", **msg}, "done": True}) + "\n"
            ).encode()
        )

    call = {"tool_calls": [{"function": {"name": "look", "arguments": {"picture": SHA}}}]}
    for show, sees in (
        (httpx.Response(200, json={"details": {}, "capabilities": ["tools", "vision"]}), True),
        (httpx.Response(200, json={"details": {}, "capabilities": ["tools"]}), False),
        (httpx.Response(200, json=[]), False),
        (httpx.Response(404, json={"error": "x"}), False),
    ):
        rec = Recorder([show, line(call), line(call), line({"content": "x"})])
        events = await shown("ollama", rec)
        given = [e["result"].get("pictures") for e in events if e["type"] == "tool_result"]
        assert all(("data" in x[0]) is sees for x in given)          # Studio shows only what the model got
        assert [r.url.path for r in rec.requests] == ["/api/show", "/api/chat", "/api/chat", "/api/chat"]
        last = rec.body(3)["messages"][-1]
        assert ("images" in last) is sees and (P.BLIND in last["content"]) is not sees


async def test_the_chat_asks_for_the_setting_once(make_gw, make_case, opener) -> None:
    make_case("c1")
    P.set_provider("anthropic", enabled=True)
    rec = Recorder(
        [
            *(ok(anthropic_tool_turn("look", {"picture": SHA}, f"t{i}")) for i in range(2)),
            ok(anthropic_text("Please turn it on.")),
        ]
    )
    s = ChatSession(
        "c1",
        "anthropic",
        gateway=make_gw(),
        transport=httpx.MockTransport(rec),
        key_lookup=lambda _p: "k" * 20,
        case_opener=opener,
    )
    events = [e async for e in s.stream([{"role": "user", "content": "look"}])]
    assert [e for e in events if "required" in e["type"]] == [{"type": "ai_images_required", "case": "c1"}]


async def test_a_model_that_refuses_a_picture_goes_on_without(shown) -> None:
    no = httpx.Response(400, json={"error": {"message": "image input is not supported"}})
    for pid, turn, end in (
        ("openai", openai_tool_turn, openai_text("x")),
        ("anthropic", anthropic_tool_turn, anthropic_text("x")),
    ):
        look = ok(turn("look", {"picture": SHA}))
        rec = Recorder([look, no, ok(turn("look", {"picture": SHA})), ok(end)])
        events = await shown(pid, rec)
        assert events[-1] == {"type": "done"} and not [e for e in events if e["type"] == "error"]
        sent = [r.content.decode() for r in rec.requests]
        assert _b64(0) in sent[1] or _b64(2) in sent[1]
        assert not any(_b64(i) in x for x in sent[2:] for i in range(4))  # none again
        assert P.BLIND in sent[2] and sent[3].count(P.BLIND) == 2
    # once: the second refusal is an error, and so is one where there is no picture
    rec = Recorder([ok(openai_tool_turn("look", {"picture": SHA})), no, no])
    assert [e for e in await shown("openai", rec) if e["type"] == "error"] and len(rec.requests) == 3
    rec = Recorder([no])
    assert [e for e in await shown("openai", rec) if e["type"] == "error"] and len(rec.requests) == 1


# --------------------------------------------------------------------------- hostile heads (security review)
def _gif(blocks: bytes) -> bytes:
    return b"GIF89a" + struct.pack("<HH", 10, 10) + bytes(3) + blocks


def test_files_of_very_many_parts_have_no_size() -> None:
    from osint_os.modules.media import _picture as M

    frame = b"\x2c" + bytes(4) + struct.pack("<HH", 10, 10) + b"\0\x02\x01x\0"
    assert M.first_size(_gif(frame + b";")) == (10, 10) and M.fixed_size(_gif(frame * 100)) == (10, 1000)
    full = b"\x2c" + bytes(4) + struct.pack("<HH", 10, 10) + b"\0\x02"
    full += (b"\xff" + b"x" * 255) * 40_000 + b"\0"
    assert M.fixed_size(_gif(full)) == (10, 10)         # 10 MB in ordinary pieces
    riff = b"RIFF" + bytes(4) + b"WEBP"
    vp8x = b"VP8X" + struct.pack("<I", 10) + bytes(4) + b"\x09\0\0\x09\0\0"
    assert M.first_size(riff + vp8x + b"JUNK\0\0\0\0" * 5000 + bytes(20)) == (10, 10)
    started = time.monotonic()
    for bad in (
        _gif(b"\x21\xfe\0" * 5_000_000 + frame),
        _gif(b"\x21\xfe" + b"\x01x" * 5_000_000 + b"\0" + frame),
        riff + vp8x + b"JUNK\0\0\0\0" * 2_000_000,
    ):
        assert M.first_size(bad) is None and M.fixed_size(bad) is None
    assert M.fixed_size(_gif(frame * 200_000)) is None
    assert time.monotonic() - started < 2


async def test_the_head_is_read_beside_the_loop_and_once(monkeypatch) -> None:
    from osint_os.modules.media import _picture as M

    calls = []

    def slow(data: bytes) -> tuple[int, int]:
        calls.append(1)
        time.sleep(0.4)
        return 10, 10

    monkeypatch.setattr(M, "first_size", slow)
    monkeypatch.setattr(Pic, "run_sandboxed", _never)
    gaps, last, stop = [], time.monotonic(), asyncio.Event()

    async def beat() -> None:
        nonlocal last
        while not stop.is_set():
            await asyncio.sleep(0.01)
            gaps.append(time.monotonic() - last)
            last = time.monotonic()

    beats = asyncio.create_task(beat())
    await asyncio.sleep(0.02)
    with pytest.raises(AssertionError, match="decoded"):
        await Pic.prepare(FLAG)
    monkeypatch.setattr(Pic, "SECONDS", 0.1)
    with pytest.raises(TimeoutError):               # the time counts from here
        await Pic.prepare(FLAG)
    stop.set()
    await beats
    assert len(calls) == 2 and max(gaps) < 0.3


async def test_two_looks_at_a_time(make_gw, case, monkeypatch) -> None:
    now, most = 0, 0

    async def prepare(data, **kw):
        nonlocal now, most
        now, most = now + 1, max(most, now + 1)
        await asyncio.sleep(0.02)
        now -= 1
        raise Pic.NoPicture("x")

    monkeypatch.setattr(Pic, "prepare", prepare)
    gw = make_gw()
    await asyncio.gather(*(_look(gw) for _ in range(6)))
    assert most == 2


# ------------------------------------------------------------------- pictures of pages: were they named?
async def test_an_older_consent_has_no_pictures_of_pages(web, rendered) -> None:  # noqa: F811
    gateway, opened = web
    url = "https://kim.example.org/"
    with opened("c1") as c:
        c.store.set_settings({"ai_web_pictures": False})          # as in a case of 1.2.0
        assert c.settings["ai_web"] is True and c.settings["ai_web_pictures"] is False
    res = await _open(gateway(), url, picture=True)
    assert res["code"] == "ai_images_off" and "off and on again" in res["error"] and rendered == []
    res = await _open(gateway(allow_ai_images=False), url, picture=True)       # that switch would not help
    assert not res["ok"] and "code" not in res
    assert (await _open(gateway(), url, render=True))["ok"]                      # the text as before
    with opened("c1") as c:
        (row,) = [r for r in c.audit() if r["params"].get("code")]
        assert row["params"]["code"] == "ai_images_off" and row["params"]["tool"] == "open_page"
        with pytest.raises(KeyError):
            c.update_settings(actor="gui", ai_web_pictures=True)
        c.update_settings(actor="gui", ai_web=False)
        assert c.settings["ai_web_pictures"] is False
        c.update_settings(actor="gui", ai_web=True)
    assert (await _open(gateway(), url, picture=True))["data"]["picture"]["width"] == 1280   # no ffmpeg here
    with opened("c1") as c:  # the larger consent covers it
        c.store.set_settings({"ai_web_pictures": False})
        (shot,) = {e["sha256"] for e in c.evidence() if e["content_type"] == "image/png"}
    assert (await _look(gateway(), shot))["code"] == "ai_images_off"
    with opened("c1") as c:
        c.update_settings(actor="cli", ai_images=True)
    assert (await _open(gateway(), url, picture=True))["data"]["picture"]["width"] == 1280   # no ffmpeg here
