"""Offline tests for media.ytdlp, media.gallerydl and media.hash_links.

Fixtures under ``fixtures/*.synthetic.*`` are SYNTHETIC: hand-written to match the documented
output of yt-dlp 2026.11.23 (``--dump-json`` info dicts) and gallery-dl 1.32.21 (``-j`` with
``output.jsonl``), not captured from real accounts.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from conftest import FakeContext, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, EgressDenied, ModuleError
from osint_os.modules.media import MODULES
from osint_os.modules.media.gallerydl import GalleryDlMeta, parse_messages
from osint_os.modules.media.hash_links import HashLinks
from osint_os.modules.media.ytdlp import YtDlpMeta, parse_lines

FIX = Path(__file__).parent / "fixtures"
PUBLIC_IP = "93.184.215.14"


def _ctx(mod, out: bytes, *, rc: int = 0, err: bytes = b"", timed_out: bool = False, settings=None):
    ctx = FakeContext(mod, settings=settings)
    for host in ("www.youtube.com", "youtu.be", "x.com", "example.org"):
        ctx.dns.add(host, "A", [PUBLIC_IP])
    ctx.bins[mod.requires_bins[0]] = BinResult(rc, out, err, timed_out)
    return ctx


def test_registered():
    names = {m.name for m in MODULES}
    assert {"media.ytdlp", "media.gallerydl", "media.hash_links"} <= names
    assert YtDlpMeta.requires_bins == ("yt-dlp",) and GalleryDlMeta.requires_bins == ("gallery-dl",)
    assert YtDlpMeta.level == GalleryDlMeta.level == "direct" and HashLinks.level == "passive"
    assert YtDlpMeta.hosts == GalleryDlMeta.hosts == HashLinks.hosts == ()


# ------------------------------------------------------------------ yt-dlp
async def test_ytdlp_video():
    url = Entity("url", "https://youtu.be/SYNTH000001")
    ctx = _ctx(YtDlpMeta, (FIX / "ytdlp_video.synthetic.ndjson").read_bytes())
    r = await run_module(YtDlpMeta, ctx, url)
    argv = ctx.bin_calls[0]["argv"]
    assert argv[0] == "yt-dlp" and argv[-2:] == ["--", "https://youtu.be/SYNTH000001"]
    for flag in (
        "--skip-download",
        "--no-playlist",
        "--dump-json",
        "--no-cookies",
        "--ignore-config",
        "--no-plugin-dirs",
        "--no-js-runtimes",
        "--no-remote-components",
        "--no-exec",
    ):
        assert flag in argv
    assert "default,-generic" in argv
    for bad in (
        "--cookies",
        "--cookies-from-browser",
        "--exec",
        "--netrc",
        "--username",
        "--load-info-json",
        "--remote-components",
        "--js-runtimes",
        "--plugin-dirs",
        "--config-locations",
    ):
        assert bad not in argv
    assert ctx.bin_calls[0]["network"] is True and not ctx.http.calls
    media = r.get("url", url.value).attrs["media"]
    # markup is kept as data; escaping is the renderer's job
    assert media["title"] == "Synthetic test video <b>bold</b>"
    assert media["uploader"] == "Example Channel" and media["channel"] == "Example Channel"
    assert media["upload_date"] == "2024-03-15" and media["duration"] == 212
    assert media["tags"][:2] == ["osint", "synthetic"] and len(media["tags"]) == 3
    assert len(media["tags"][2]) <= 101
    assert "formats" not in media
    assert r.values("account") == {
        "https://www.youtube.com/@example-channel",
        "https://www.youtube.com/channel/UCsynthSYNTHsynthSYNTH00",
    }
    assert r.get("account", "https://www.youtube.com/@example-channel").attrs["site"] == "Youtube"
    assert r.values("username") == {"example-channel"}
    assert len(r.rels("has_account")) == 1
    links = r.values("url")
    assert {
        "https://example.org/about",
        "https://shop.example.net/item?id=7",
        "https://www.youtube.com/watch?v=SYNTH000001",
    } <= links
    assert r.values("image") == {"https://i.ytimg.com/vi/SYNTH000001/maxresdefault.jpg"}
    assert len(r.evidence) == 1 and r.evidence[0].sha256 in ctx.evidence


async def test_ytdlp_flat_playlist_never_uses_the_generic_extractor():
    url = Entity("url", "https://www.youtube.com/playlist?list=PLsynth")
    ctx = _ctx(
        YtDlpMeta,
        (FIX / "ytdlp_playlist_flat.synthetic.ndjson").read_bytes(),
        settings={"modules": {"media.ytdlp": {"allow_generic": True, "max_items": 2}}},
    )
    r = await run_module(YtDlpMeta, ctx, url)
    argv = ctx.bin_calls[0]["argv"]
    # the removed setting has no effect: the generic extractor would fetch any URL it finds
    assert argv[argv.index("--use-extractors") + 1] == "default,-generic" and "1:2" in argv
    entries = {e for e in r.values("url") if "watch?v=" in e}
    assert entries == {
        "https://www.youtube.com/watch?v=SYNTH000000",
        "https://www.youtube.com/watch?v=SYNTH000001",
    }
    assert len([x for x in r.rels("links_to") if x[0] == url.id]) == 2


@pytest.mark.parametrize(
    "out",
    [
        b"",
        b"   \n\n",
        b"garbage\x00\xff not json\n",
        b"[1,2,3]\n",
        b'"str"\n',
        b"{" * 100_000 + b"\n",
        b'{"unterminated": \n',
    ],
)
async def test_ytdlp_empty_or_garbage(out):
    ctx = _ctx(YtDlpMeta, out, rc=1, err=b"ERROR: Unsupported URL\x1b[0m")
    with pytest.raises(ModuleError, match="Unsupported URL") as err:
        await run_module(YtDlpMeta, ctx, Entity("url", "https://example.org/x"))
    assert err.value.code == "bad_input" and not ctx.evidence


async def test_ytdlp_huge_and_hostile_output():
    big = {
        "id": "a",
        "title": "T" * 50_000,
        "description": "D" * 1_000_000 + " https://evil.example/x",
        "tags": [str(i) for i in range(10_000)],
        "upload_date": "not-a-date",
        "duration": float("inf"),
        "uploader_url": "javascript:alert(1)",
        "thumbnail": "file:///etc/passwd",
        "webpage_url": "http://127.0.0.1:8080/",
    }
    huge_line = json.dumps({"id": "b", "pad": "x" * 6_000_000}).encode()
    out = json.dumps(big).encode() + b"\nnoise\n" + huge_line + b"\n"
    ctx = _ctx(YtDlpMeta, out, timed_out=True)
    r = await run_module(YtDlpMeta, ctx, Entity("url", "https://example.org/v"))
    media = r.get("url", "https://example.org/v").attrs["media"]
    assert len(media["title"]) <= 301 and len(media["description"]) <= 2001
    assert len(media["tags"]) == 50 and "upload_date" not in media and "duration" not in media
    assert "uploader_url" not in media and "thumbnail" not in media
    assert not r.values("account") and not r.values("image")
    assert "https://evil.example/x" not in r.values("url")  # beyond the description cap
    msgs = " ".join(m.message for m in r.logs)
    assert "timed out" in msgs and "malformed" in msgs


def test_parse_lines_caps():
    out = b"\n".join(json.dumps({"id": str(i)}).encode() for i in range(500))
    items, skipped = parse_lines(out, 10)
    assert len(items) == 10 and skipped == 0


@pytest.mark.parametrize(
    "target",
    [
        "http://127.0.0.1:8765/",
        "http://[::1]/",
        "http://10.0.0.5/v",
        "http://169.254.169.254/latest",
        "http://studio.local/",
        "http://printer.home.arpa/",
        "http://0.0.0.0:8765/",
    ],
)
async def test_ytdlp_refuses_local_targets(target):
    ctx = _ctx(YtDlpMeta, b"{}")
    with pytest.raises(ModuleError, match="refusing|not an http"):  # [::1] fails URL re-normalisation
        await run_module(YtDlpMeta, ctx, Entity("url", target))
    assert not ctx.bin_calls


async def test_ytdlp_refuses_names_resolving_private():
    ctx = _ctx(YtDlpMeta, b"{}")
    ctx.dns.add("rebind.example.com", "A", [PUBLIC_IP])
    ctx.dns.add("rebind.example.com", "AAAA", ["::ffff:127.0.0.1"])
    with pytest.raises(ModuleError, match="non-public"):
        await run_module(YtDlpMeta, ctx, Entity("url", "https://rebind.example.com/v"))
    with pytest.raises(ModuleError, match="does not resolve"):
        await run_module(YtDlpMeta, ctx, Entity("url", "https://nx.example.com/v"))
    assert not ctx.bin_calls


async def test_ytdlp_tor_mode_skips_dns_precheck():
    ctx = _ctx(YtDlpMeta, (FIX / "ytdlp_video.synthetic.ndjson").read_bytes())

    async def denied(name, rdtype):
        raise EgressDenied("DNS lookups are disabled in Tor mode")

    ctx.dns.resolve = denied
    r = await run_module(YtDlpMeta, ctx, Entity("url", "https://www.youtube.com/watch?v=SYNTH000001"))
    assert r.values("account") and ctx.bin_calls


async def test_ytdlp_dash_url_is_not_an_option():
    ctx = _ctx(YtDlpMeta, (FIX / "ytdlp_video.synthetic.ndjson").read_bytes())
    await run_module(YtDlpMeta, ctx, Entity("url", "https://www.youtube.com/--exec=id"))
    argv = ctx.bin_calls[0]["argv"]
    assert argv[-2] == "--" and argv[-1].startswith("https://")


# ------------------------------------------------------------------ gallery-dl
async def test_gallerydl_post():
    url = Entity("url", "https://x.com/example_user/status/1700000000000000001")
    ctx = _ctx(GalleryDlMeta, (FIX / "gallerydl_post.synthetic.jsonl").read_bytes())
    r = await run_module(GalleryDlMeta, ctx, url)
    argv = ctx.bin_calls[0]["argv"]
    assert argv[0] == "gallery-dl" and argv[-3:] == ["-j", "--", url.value]
    for flag in ("--config-ignore", "--no-download", "--no-postprocessors", "--no-input"):
        assert flag in argv
    for bad in (
        "--cookies",
        "--cookies-from-browser",
        "-u",
        "-p",
        "--netrc",
        "--exec",
        "-X",
        "-c",
        "--write-metadata",
    ):
        assert bad not in argv
    gal = r.get("url", url.value).attrs["gallery"]
    assert gal["category"] == "twitter" and gal["posts"] == 1 and gal["files"] == 3 and gal["children"] == 1
    post = gal["post_metadata"][0]
    assert post["date"] == "2024-03-15 10:00:00" and post["authors"] == ["example_user"]
    assert "<script>" in post["description"]  # stored as untrusted data, never executed
    assert r.values("username") == {"example_user"}
    urls = r.values("url")
    assert {
        "https://pbs.twimg.com/media/SYNTHimg1.jpg?name=orig",
        "https://pbs.twimg.com/media/SYNTHimg2.jpg?name=orig",
        "https://x.com/example_user/status/1700000000000000002",
        "https://example.org/blog",
    } <= urls
    assert not any(u.startswith("ytdl:") for u in urls)
    assert r.get("url", "https://pbs.twimg.com/media/SYNTHimg1.jpg?name=orig").attrs["role"] == "media"
    assert not ctx.http.calls and len(r.evidence) == 1


async def test_gallerydl_settings_clamped_and_array_form():
    msgs = [
        [2, {"category": "site", "title": "t", "user": "Some Name"}],
        [3, "https://cdn.example.org/a.png", {"extension": "png", "width": "999"}],
        [-1, {"error": "HttpError", "message": "403 Forbidden"}],
    ]
    out = json.dumps(msgs, indent=2).encode()
    ctx = _ctx(
        GalleryDlMeta, out, settings={"modules": {"media.gallerydl": {"max_files": 10**9, "max_posts": "x"}}}
    )
    r = await run_module(GalleryDlMeta, ctx, Entity("url", "https://example.org/g"))
    argv = ctx.bin_calls[0]["argv"]
    assert "1-1000" in argv and "1-50" in argv
    assert not r.values("username")  # "Some Name" is not a username
    f = r.get("url", "https://cdn.example.org/a.png")
    assert "width" not in f.attrs  # non-int from untrusted metadata is dropped
    assert any("403" in m.message for m in r.logs)


@pytest.mark.parametrize(
    "out", [b"", b"\n", b"not json", b"[[[[", b'{"a":1}\n', b"[true]\n", b"[]\n", b"[" * 200_000]
)
async def test_gallerydl_empty_or_garbage(out):
    ctx = _ctx(GalleryDlMeta, out, rc=64, err=b"[gallery-dl][error] Unsupported URL")
    with pytest.raises(ModuleError, match="Unsupported URL") as err:
        await run_module(GalleryDlMeta, ctx, Entity("url", "https://example.org/x"))
    assert err.value.code == "bad_input" and not ctx.evidence


async def test_gallerydl_huge_output_capped():
    lines = [json.dumps([3, f"https://cdn.example.org/{i}.jpg", {"extension": "jpg"}]) for i in range(5000)]
    ctx = _ctx(
        GalleryDlMeta,
        ("\n".join(lines)).encode(),
        settings={"modules": {"media.gallerydl": {"max_files": 20}}},
    )
    r = await run_module(GalleryDlMeta, ctx, Entity("url", "https://example.org/g"))
    assert len([u for u in r.values("url") if u.startswith("https://cdn.example.org/")]) == 20
    msgs, _ = parse_messages(b"\n".join(x.encode() for x in lines), 100)
    assert len(msgs) == 100


async def test_gallerydl_refuses_local():
    ctx = _ctx(GalleryDlMeta, b"")
    with pytest.raises(ModuleError, match="refusing"):
        await run_module(GalleryDlMeta, ctx, Entity("url", "http://192.168.1.1/admin"))
    assert not ctx.bin_calls


# ------------------------------------------------------------------ hash links
@pytest.mark.parametrize(
    "h,algo,expected",
    [
        ("d41d8cd98f00b204e9800998ecf8427e", "md5", {"virustotal", "malwarebazaar", "urlhaus", "google"}),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1", {"virustotal", "circl_hashlookup"}),
        (
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            "sha256",
            {"virustotal", "malwarebazaar", "hybrid_analysis", "tria_ge", "alienvault_otx", "urlhaus"},
        ),
    ],
)
async def test_hash_links(h, algo, expected):
    ctx = FakeContext(HashLinks)
    e = Entity("hash", h)
    r = await run_module(HashLinks, ctx, e)
    out = r.get("hash", h.lower()).attrs
    assert out["algorithm"] == algo and expected <= set(out["hash_links"])
    assert "nothing was queried" in out["hash_links_note"]
    for name, link in out["hash_links"].items():
        p = urlsplit(link)
        assert p.scheme == "https" and h.lower() in link, name
    assert out["hash_links"]["virustotal"] == f"https://www.virustotal.com/gui/search/{h.lower()}"
    if algo != "sha1":
        assert f"search={algo}%3A{h.lower()}" in out["hash_links"]["malwarebazaar"]
    assert not ctx.http.calls and not ctx.bin_calls


async def test_hash_links_unknown_length_and_spoofed_algorithm():
    e = Entity("hash", "deadbeef")
    e.attrs["algorithm"] = "sha256"
    r = await run_module(HashLinks, FakeContext(HashLinks), e)
    out = r.get("hash", "deadbeef").attrs
    assert set(out["hash_links"]) == {"google"} and "algorithm" not in out
    assert r.logs
