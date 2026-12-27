"""media.link_info: times in ids, addresses inside addresses, parts that point to a person."""

from __future__ import annotations

import base64
import time
from datetime import UTC, datetime
from urllib.parse import quote

import pytest
from conftest import FakeContext, run_module

from osint_os.core.entities import Entity
from osint_os.modules.media.link_info import LinkInfo, parts, times, unwrap

NOW = datetime(2026, 12, 26, tzinfo=UTC).timestamp()
MS = int(datetime(2024, 5, 1, 10, tzinfo=UTC).timestamp()) * 1000
X = (MS - 1288834974657) << 22
D = (MS - 1420070400000) << 22
SAY = "2024-05-01T10:00:00Z"


def got(url: str) -> list[tuple[str, str]]:
    return [(t["kind"], t["time"]) for t in times(url, NOW)]


@pytest.mark.parametrize(
    ("url", "kinds"),
    [
        (f"https://x.com/someone/status/{X}?s=20", ["x_post"]),
        (f"https://mobile.twitter.com/i/web/status/{X}/photo/1", ["x_post"]),
        (f"https://x.com/i/user/{X}", ["x_account"]),
        (f"https://twitter.com/intent/user?user_id={X}", ["x_account"]),
        (
            f"https://discord.com/channels/{D}/{D + 1}/{D + 2}",
            ["discord_server", "discord_channel", "discord_message"],
        ),
        (f"https://discord.com/channels/@me/{D}/{D + 2}", ["discord_channel", "discord_message"]),
        (
            f"https://cdn.discordapp.com/attachments/{D}/{D + 1}/a.png?ex=1",
            ["discord_channel", "discord_file"],
        ),
        (f"https://discord.com/users/{D}", ["discord_account"]),
        (f"https://mastodon.example/@a@b.example/{MS << 16}", ["mastodon_post"]),
        (f"https://social.example/users/a/statuses/{MS << 16}", ["mastodon_post"]),
        (f"https://www.tiktok.com/@a.b/video/{MS // 1000 << 32}", ["tiktok_video"]),
    ],
)
def test_ids_of_known_sites(url, kinds):
    assert got(url) == [(k, SAY) for k in kinds]


def test_published_examples():
    # worked out by hand: (175928847299117063 >> 22) + 1420070400000 = 1462015105796
    assert got("https://discord.com/users/175928847299117063") == [
        ("discord_account", "2016-04-30T11:18:25Z")
    ]
    # RFC 9562, appendix A: the same moment in version 1, 6 and 7
    for u in (
        "C232AB00-9414-11EC-B3C8-9F6BDECED846",
        "1EC9414C-232A-6B00-B3C8-9F6BDECED846",
        "017F22E2-79B0-7CC3-98C4-DC0C0C07398F",
    ):
        assert got(f"https://a.example/f/{u}.jpg") == [("uuid", "2022-02-22T19:22:22Z")]
        assert got(f"https://a.example/?id={u.lower()}") == [("uuid", "2022-02-22T19:22:22Z")]
    # the ULID specification: 01ARZ3NDEKTSV4RRFFQ69G5FAV
    assert got("https://a.example/01ARZ3NDEKTSV4RRFFQ69G5FAV") == [("ulid", "2016-07-30T23:54:10Z")]
    # 0x507f191e = 1350506782 seconds
    assert got("https://a.example/507f191e810c19729de860ea") == [("objectid", "2012-10-17T20:46:22Z")]


@pytest.mark.parametrize(
    "url",
    [
        "https://x.com/jack/status/20",
        "https://x.com/i/user/12",
        "https://x.com/a/status/29700859247",
        f"https://x.com/a/status/{int((NOW + 2 * 86400) * 1000 - 1288834974657) << 22}",
        f"https://notx.com/a/status/{X}",
        f"https://x.com.evil.example/a/status/{X}",
        "https://social.example/@a/123456789012345678901",
        "https://social.example/@a/1234567",
        f"https://medium.com/@a/{MS << 16}",
        "https://a.example/550e8400-e29b-41d4-a716-446655440000",  # version 4: random
        "https://a.example/00000000-0000-1000-8000-000000000000",  # version 1, year 1582
        "https://a.example/ffffffffffffffffffffffff",
        "https://a.example/650000000000000000000000",
        "https://a.example/7ZZZZZZZZZZZZZZZZZZZZZZZZZ",
        "https://a.example/507f191e810c19729de860ea507f191e",
        "https://a.example/",
    ],
)
def test_no_time_out_of_nothing(url):
    assert got(url) == []


def test_what_is_not_certain_says_so():
    assert times(f"https://www.tiktok.com/@a/video/{MS // 1000 << 32}", NOW)[0]["unconfirmed"] is True
    assert times("https://a.example/507f191e810c19729de860ea", NOW)[0]["unconfirmed"] is True
    assert "unconfirmed" not in times(f"https://x.com/a/status/{X}", NOW)[0]


T = "https://shop.example/a?b=1&c=2"
Q = quote(T, safe="")


@pytest.mark.parametrize(
    ("url", "way"),
    [
        (f"https://www.google.com/url?sa=t&url={Q}&usg=x", "Google"),
        (f"https://www.google.co.kr/url?q={Q}", "Google"),
        (f"https://l.facebook.com/l.php?u={Q}&h=x", "Facebook"),
        (f"https://eur02.safelinks.protection.outlook.com/?url={Q}&data=05", "Microsoft Safe Links"),
        (f"https://www.youtube.com/redirect?event=x&q={Q}", "YouTube"),
        (f"https://duckduckgo.com/l/?uddg={Q}", "DuckDuckGo"),
        (
            "https://www.bing.com/ck/a?p=1&u=a1" + base64.urlsafe_b64encode(T.encode()).decode().rstrip("="),
            "Bing",
        ),
        (
            "https://urldefense.proofpoint.com/v2/url?u=https-3A__shop.example_a-3Fb-3D1-26c-3D2&d=x",
            "Proofpoint",
        ),
        (
            "https://urldefense.com/v3/__https://shop.example/a*b=1*c=2__;"
            + base64.urlsafe_b64encode(b"?&").decode()
            + "!!abc!def$",
            "Proofpoint",
        ),
        (
            "https://urldefense.com/v3/__https:/shop.example/a**A=1&c=2__;"
            + base64.urlsafe_b64encode(b"?b").decode()
            + "!!abc!def$",
            "Proofpoint",
        ),
        (f"https://any.example/login?next={Q}", "any.example"),
        (f"https://any.example/login?next={quote(Q)}", "any.example"),
    ],
)
def test_wrappers(url, way):
    assert unwrap(url) == (T, [way], False)


def test_amp_and_what_is_no_wrapper():
    assert unwrap("https://www.google.com/amp/s/news.example/a")[0] == "https://news.example/a"
    assert unwrap("https://news-example.cdn.ampproject.org/c/s/news.example/a")[0] == "https://news.example/a"
    for url in (
        "https://a.example/?url=javascript:alert(1)",
        "https://a.example/?url=file:///etc/passwd",
        "https://a.example/?url=/next",
        "https://a.example/?text=https://b.example/",
        "https://a.example/",
        "https://a.example/?url=https://%5B",
        "https://google.com.evil.example/url?x=https://b.example/",
    ):
        assert unwrap(url) == (url, [], False)


def test_layers_end():
    def packed(n: int) -> str:
        url = "https://end.example/"
        for _ in range(n):
            url = "https://a.example/?url=" + quote(url, safe="")
        return url

    assert unwrap(packed(5)) == ("https://end.example/", ["a.example"] * 5, False)
    url, way, more = unwrap(packed(6))
    assert more and len(way) == 5 and url == packed(1)
    itself = "https://a.example/?url=https://a.example/?url=https://a.example/"
    assert unwrap(itself)[0] == "https://a.example/"


def test_parts():
    def named(url: str) -> dict[str, bool]:
        return {p["name"]: p.get("person", False) for p in parts(url)}

    assert named("https://www.instagram.com/p/x/?igsh=abc&utm_source=y&other=1") == {
        "igsh": True,
        "utm_source": False,
    }
    assert named("https://youtu.be/x?si=abc&t=30") == {"si": True}  # t is a time there
    assert named("https://x.com/a/status/1?s=20&t=abc") == {"s": False, "t": True}
    assert named("https://shop.example/?si=1&s=boots&t=1&r=2&data=3&fbclid=9") == {"fbclid": False}
    assert named("https://eur01.safelinks.protection.outlook.com/?url=x&data=y") == {"data": True}


async def said(url: str):
    r = await run_module(LinkInfo, FakeContext(LinkInfo), Entity("url", url))
    return r, {x.code: x.message for x in r.logs}


async def test_module():
    inner = f"https://x.com/a/status/{X}?t=SHARED&s=20"
    r, notes = await said("https://l.facebook.com/l.php?u=" + quote(inner, safe="") + "&fbclid=CLICKED")
    target = r.get("url", inner)
    assert [(x.kind, x.dst) for x in r.relations] == [("links_to", target.id)]
    assert target.attrs["link_info"]["times"][0] == {"kind": "x_post", "time": SAY, "id": str(X)}
    assert "2024-05-01 10:00:00 UTC" in notes["link_time_x_post"] and "x.com" in notes["link_target"]
    assert notes["link_sharer"].endswith("pass the link on") and ": t. " in notes["link_sharer"]
    assert "fbclid" in notes["link_tracking"]
    assert "CLICKED" not in str(r.logs) and "SHARED" not in str([e.attrs for e in r.entities])


async def test_nothing_to_say():
    r, notes = await said("https://a.example/page")
    assert list(notes) == ["link_nothing"] and not r.entities


@pytest.mark.parametrize(
    "inner",
    [
        "https://kim:hunter2pass@intra.example/x",
        "https://intra.example/reset?token=Zk3v9QpL7xW2mN8rT4yB",
        "https://hooks.slack.com/services/T0000/B0000/Zk3v9QpL7xW2mN8rT4yB",
    ],
)
async def test_secrets_inside(inner):
    r, notes = await said("https://a.example/?url=" + quote(inner, safe=""))
    # the link itself is what the investigator gave
    text = str([(e.value if "//a.example" not in e.value else "", e.attrs) for e in r.entities]) + str(r.logs)
    assert "hunter2pass" not in text and "Zk3v9QpL7xW2mN8rT4yB" not in text and "link_secret" in notes
    assert {e.value for e in r.entities if e.value.count("/") == 3 and "//a.example" not in e.value}


async def test_id_beside_a_secret_is_left_out():
    r, notes = await said(
        f"https://discord.com/api/webhooks/{D}/Zk3v9QpL7xW2mN8rT4yBZk3v9QpL7xW2mN8rT4yB"
        "?id=017F22E2-79B0-7CC3-98C4-DC0C0C07398F"
    )
    assert r.entities[0].attrs["link_info"]["times"] == [{"kind": "uuid", "time": "2022-02-22T19:22:22Z"}]


def test_hostile_links_take_no_time():
    start = time.monotonic()
    for body in (
        "?" + "&" * 4000,
        "?url=" + "https://b.cc/?url=" * 200,
        "?u=" + "%25" * 1300,
        "?" + "a=b;" * 1000,
        "65f0aabbccddeeff00112233/" * 160,
        "01ARZ3NDEKTSV4RRFFQ69G5FAV/" * 150,
        "0" * 4000,
        "-" * 4000,
        "0123abcd-" * 440,
    ):
        url = "https://a.example/" + body
        times(url, NOW), parts(url), unwrap(url)
    unwrap("https://urldefense.com/v3/__https://a.b/" + "*" * 2000 + "__;" + "A" * 1900 + "!")
    unwrap("https://urldefense.com/v3/__" + "__;" * 1300)
    assert time.monotonic() - start < 2


@pytest.mark.parametrize("hidden", ["%00", "%0a", "%7f", "%E2%80%AE", "%E2%80%8B"])
def test_a_target_with_characters_nobody_sees_is_none(hidden):
    url = f"https://www.google.com/url?q=https://b.example/{hidden}x"
    assert unwrap(url) == (url, [], False)


def test_the_next_word_of_a_text_is_no_part_of_a_link():
    from osint_os.modules.media._textscan import candidates

    text = "https://naver.me/abcd비밀번호는 https://ko.wikipedia.org/wiki/서울 https://한글.kr/가"
    assert [v for t, v in candidates(text) if t == "url"] == [
        "https://naver.me/abcd", "https://ko.wikipedia.org/wiki/서울", "https://한글.kr/가"]
