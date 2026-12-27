"""media.chat_export: Telegram, WhatsApp and mbox, damaged and hostile files. All of it is made up."""

from __future__ import annotations

import base64
import io
import json
import time
import zipfile
from datetime import UTC, date, datetime
from email.errors import HeaderParseError

import pytest
from conftest import FakeContext, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import ModuleError
from osint_os.modules.media import _chat, chat_export
from osint_os.modules.media._chat import analyse, date_order
from osint_os.modules.media.chat_export import ChatExport


def read(data: bytes | str) -> dict:
    data = data.encode() if isinstance(data, str) else data
    return analyse(io.BytesIO(data), time.monotonic() + 30)


def people(r: dict) -> dict:
    return {p["value"]: p["messages"] for p in r["people"]}


def items(r: dict) -> dict:
    return {i["value"]: i["count"] for i in r["items"]}


def msg(i: int, who: int | None = 1, text="hi", **more) -> dict:
    d = datetime(2024, 5, 1, 10, i % 60, tzinfo=UTC)
    return {
        "id": i,
        "type": "message",
        "date": d.strftime("%Y-%m-%dT%H:%M:%S"),
        "date_unixtime": str(int(d.timestamp())),
        "from": f"Name {who}",
        "from_id": f"user{who}",
        "text": text,
        **more,
    }


CHAT = {
    "name": "Team",
    "type": "private_group",
    "id": 77,
    "messages": [
        {
            "id": 1,
            "type": "service",
            "date": "2024-05-01T09:00:00",
            "date_unixtime": "1714554000",
            "actor": "Boss",
            "actor_id": "user9",
            "action": "create_group",
            "text": "",
        },
        msg(
            2,
            1,
            [
                "see ",
                {"type": "text_link", "text": "here", "href": "https://a.example/x"},
                " or ",
                {"type": "link", "text": "https://b.example/y"},
            ],
        ),
        msg(3, 2, "https://b.example/y again, call +44 20 7946 0958 or kim@mail.example"),
        msg(
            4,
            1,
            "",
            contact_information={"first_name": "A", "last_name": "", "phone_number": "0049 30 1234567"},
        ),
    ],
}


# ------------------------------------------------------------------ Telegram
def test_telegram_chat():
    r = read(json.dumps(CHAT, indent=1))
    assert (r["format"], r["messages"], r["service"], r["name"]) == ("Telegram", 3, 1, "Team")
    assert people(r) == {"telegram:user1": 2, "telegram:user2": 1, "telegram:user9": 0}
    assert items(r) == {
        "https://b.example/y": 2,
        "https://a.example/x": 1,
        "+442079460958": 1,
        "kim@mail.example": 1,
        "+49301234567": 1,
    }
    assert (r["first"], r["last"], r["zone"]) == ("2024-05-01T09:00", "2024-05-01T10:04", "utc")


def test_telegram_account_and_old_export():
    old = {
        "id": 1,
        "type": "message",
        "date": "2019-01-02T03:04:05",
        "from": "Old",
        "from_id": 5,
        "text": "x",
    }
    r = read(
        json.dumps(
            {
                "about": "Here is the data",
                "personal_information": {"user_id": 1, "x": [{"a": "]}"}]},
                "contacts": {"list": [{"first_name": "Z", "phone_number": "0049123456789"}]},
                "chats": {"about": "x", "list": [CHAT, {**CHAT, "name": "Two"}, 5]},
                "left_chats": {"list": [{"type": "public_channel", "id": 3, "messages": [old]}]},
            }
        )
    )
    assert (r["messages"], r["chats"], r["name"]) == (7, 3, "")
    assert people(r)["telegram:user1"] == 4 and people(r)["telegram:user5"] == 1
    assert r["zone"] == "local" and "+49123456789" not in items(r)  # his address book is not the chat


def test_telegram_over_the_chunks(monkeypatch):
    whole = read(json.dumps(CHAT, ensure_ascii=False))
    for size in (1, 7, 64):
        monkeypatch.setattr(_chat, "CHUNK", size)
        assert read(json.dumps(CHAT, ensure_ascii=False)) == whole


@pytest.mark.parametrize(
    "bad",
    [
        '{"id":1,"type":"message","text":tru}',
        '{"id":1,"type":"message","text":"a\nb"}',
        "[" * 100_000 + "]" * 100_000,
        '{"id":' + "9" * 5000 + "}",
        '"text"',
        "{}",
    ],
)
def test_one_bad_message_does_not_end_it(bad):
    good = json.dumps(msg(1))
    r = read(f'{{"type":"personal_chat","id":1,"messages":[{good},{bad},{good}]}}')
    assert (r["messages"], r["unreadable"], r["damaged"]) == (2, 1, False)


def test_telegram_strange_values():
    good = json.dumps(msg(1))
    odd = (
        '{"id":NaN,"type":"message","from":"\\ud800\\u202eevil","from":"twice","from_id":"user3","text":'
        '[1,null,{"text":5},{"text":"https://c.example/\\ud800"}],"date_unixtime":"99999999999"}'
    )
    r = read(f'{{"type":"personal_chat","id":1,"messages":[{good},{odd}]}}')
    assert r["messages"] == 2 and r["last"] == "2024-05-01T10:01"
    json.dumps(r, ensure_ascii=False).encode()  # no half characters
    assert [p["name"] for p in r["people"]] == ["Name 1", "twice"]


def test_cut_off_and_not_telegram():
    text = json.dumps(CHAT)
    r = read(text[: text.index('"id": 4')])
    assert r["damaged"] and r["messages"] == 2
    assert read(text + "x")["damaged"]
    for other in (
        '{"a": 1}',
        '{"messages": [{"role": "user"}]}',
        "{",
        '{"chats": 5}',
        "[1]",
        '{"messages": {}}',
    ):
        assert read(other) == {"format": None}


# ------------------------------------------------------------------ KakaoTalk
KT = {
    "computer": "\ufeff우리 모임 3 님과 카카오톡 대화\r\n저장한 날짜 : 2024-01-02 10:00:00\r\n\r\n"
                "--------------- 2023년 12월 30일 토요일 ---------------\r\n"
                "[김철수] [오후 9:15] 안녕\r\n둘째 줄 https://a.example/x\r\n"
                "이영희님이 들어왔습니다.\r\n"
                "--------------- 2024년 1월 2일 화요일 ---------------\r\n[이영희] [오전 12:05] 응\r\n",
    "phone": "우리 모임 님과 카카오톡 대화\n저장한 날짜 : 2024년 1월 2일 오전 10:00\n\n\n"
             "2023년 12월 30일 오후 9:15\n"
             "2023년 12월 30일 오후 9:15, 김철수 : 안녕\n둘째 줄 https://a.example/x\n"
             "2023년 12월 30일 오후 9:16, 이영희님이 들어왔습니다.\n2024년 1월 2일 오전 12:05\n"
             "2024년 1월 2일 오전 12:05, 이영희 : 응\n",
    "iphone": "우리 모임 카카오톡 대화\n저장한 날짜 : 2024. 1. 2. 오전 10:00\n\n2023년 12월 30일 토요일\n"
              "2023. 12. 30. 21:15, 김철수 : 안녕\n둘째 줄 https://a.example/x\n2024년 1월 2일 화요일\n"
              "2024. 1. 2. 0:05, 이영희 : 응\n",
    "english": "KakaoTalk Chats with Club\nDate Saved : 2024-01-02 10:00:00\n\n"
               "--------------- Saturday, December 30, 2023 ---------------\n[김철수] [9:15 PM] hi\n"
               "둘째 줄 https://a.example/x\n--------------- Tuesday, January 2, 2024 ---------------\n"
               "[이영희] [12:05 AM] ok\n",
}


@pytest.mark.parametrize("form", KT)
@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_kakaotalk_forms(form, encoding):
    r = read(KT[form].encode(encoding))
    assert (r["format"], r["messages"]) == ("KakaoTalk", 2)
    assert people(r) == {"김철수": 1, "이영희": 1}
    assert items(r) == {"https://a.example/x": 1}
    assert (r["first"], r["last"], r["zone"]) == ("2023-12-30T21:15", "2024-01-02T00:05", "local")
    assert "안녕" not in json.dumps(r, ensure_ascii=False)


def test_kakaotalk_strange_files():
    head = "가 님과 카카오톡 대화\n저장한 날짜 : x\n"
    assert read(head)["format"] is None                                 # a title alone is no chat
    assert read("가 님과 카카오톡 대화가 재미있었다\n[가] [오후 1:00] x\n")["format"] is None
    assert read(head + "[가] [오후 13:00] x\n")["format"] is None       # no such time
    r = read(head + "[가] [오후 1:00] x\n")                             # no line with the day: no date
    assert r["messages"] == 1 and "first" not in r
    r = read(head + "2023년 13월 40일 월요일\n[가] [오후 1:00] x\n2023년 1월 1일 오후 1:00, 나 : y\n")
    assert people(r) == {"가": 1} and "first" not in r                   # the other form is text of a message


# ------------------------------------------------------------------ WhatsApp
N = "\u202f"
WA = {
    "android us": f"12/30/23, 9:15{N}PM - Messages and calls are end-to-end encrypted.\n"
    f"12/31/23, 9:15{N}PM - Kim: hi\nhttps://a.example/x\n1/2/24, 12:05{N}AM - +1 (202) 555-0143: yo\n",
    "iphone us": f"[12/30/23, 9:15:01{N}PM] Fam: \u200eMessages and calls are end-to-end encrypted.\n"
    f"[12/31/23, 9:15:03{N}PM] Kim: hi\nhttps://a.example/x\n"
    f"\u200e[1/2/24, 12:05:59{N}AM] \u202a+1{chr(0xA0)}(202){chr(0xA0)}555-0143\u202c: \u200eimage omitted\n",
    "german": "30.12.23, 21:15 - Nachrichten sind verschlüsselt.\n31.12.23, 21:15 - Kim: hi\nhttps://a.example/x\n"
    "02.01.24, 00:05 - +1 202 555 0143: yo\n",
    "german iphone": "[30.12.23, 21:15:01] Fam: \u200eNachrichten\r\n[31.12.23, 21:15:03] Kim: hi\r\n"
    "https://a.example/x\r\n[02.01.24, 00:05:07] +1 202 555 0143: yo\r\n",
    "korean": "[2023. 12. 30. 오후 9:15:01] Fam: \u200e메시지와 통화는 암호화됩니다.\n"
    "[2023. 12. 31. 오후 9:15:03] Kim: hi\nhttps://a.example/x\n"
    "[2024. 1. 2. 오전 12:05:09] +1 202 555 0143: yo\n",
    "korean android": "23. 12. 30. 오후 9:15 - 메시지와 통화\n23. 12. 31. 오후 9:15 - Kim: hi\nhttps://a.example/x\n"
    "24. 1. 2. 오전 12:05 - +1 202 555 0143: yo\n",
    "iso": "2023-12-30, 21:15 - x\n2023-12-31, 21:15 - Kim: hi\nhttps://a.example/x\n"
    "2024-01-02, 00:05 - +1 202 555 0143: yo\n",
}


@pytest.mark.parametrize("form", WA)
@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_whatsapp_forms(form, encoding):
    r = read(WA[form].encode(encoding))
    assert (r["format"], r["messages"], r["service"]) == ("WhatsApp", 2, 1)
    assert people(r) == {"Kim": 1, "+12025550143": 1}
    assert {p["type"] for p in r["people"]} == {"person", "phone"}
    assert items(r) == {"https://a.example/x": 1}
    assert (r["first"], r["last"], r["zone"]) == ("2023-12-30T21:15", "2024-01-02T00:05", "local")


def test_the_chat_itself_is_no_participant():
    fam = "[31.12.23, 21:15:03] Fam: \u200e"
    r = read(f"{fam}Messages are encrypted.\n{fam}Lee changed the icon\n[31.12.23, 21:16:03] Kim: hi\n")
    assert people(r) == {"Kim": 1} and r["service"] == 2
    r = read(f"{fam}Messages are encrypted.\n[31.12.23, 21:16:03] Fam: hi\n{fam}image omitted\n")
    assert people(r) == {"Fam": 2} and r["service"] == 1        # a chat of two has the name of the other


def test_dates_are_never_guessed():
    r = read("1/2/24, 10:00 - Kim: a\n3/2/24, 10:00 - Kim: b\n")
    assert r["zone"] == "unknown" and "first" not in r and r["messages"] == 2
    r = read("31/1/24, 10:00 - Kim: a\n1/31/24, 10:00 - Kim: b\n")  # no order fits
    assert r["zone"] == "unknown" and "first" not in r


def test_date_order():
    def days(*texts: str) -> list:
        return [
            (int(a), int(b), int(c), len(a) == 4, len(c) == 4) for a, b, c in (t.split("/") for t in texts)
        ]

    assert date_order(days("1/2/24", "13/2/24")) == "dmy"
    assert date_order(days("1/2/24", "2/13/24")) == "mdy"
    assert date_order(days("2024/1/2")) == "ymd"
    assert date_order(days("24/1/2", "24/1/31")) == "ymd"
    assert date_order(days("1/2/2024", "3/4/2024")) is None and date_order([]) is None
    assert date_order(days("14/3/15")) is None  # 14 March 2015, 15 March 2014
    # an American chat into which somebody pasted a line with a British date
    chat = [f"{m}/{d}/24" for m in range(1, 5) for d in range(1, 13, 3)]
    assert date_order(days(*chat, "25/4/24")) is None and date_order(days(*chat, "4/25/24")) == "mdy"
    assert date_order(days(f"1/13/{date.today().year % 100 + 2}")) is None  # not yet


def test_whatsapp_lines_that_look_alike():
    r = read(
        "5/13/24, 10:00 - Kim: a\n"
        '5/13/24, 10:01 - Kim changed the subject to "x: y"\n'
        "5/13/24, 10:02 - Lee left\n"
        "[5/13/24, 10:03:00] Fake: pasted in the other form\n"
        "5/13/24 99:99 - Fake: no time\n"
        "5/13/24, 10:04 - ~ Push: b\n"
    )
    assert people(r) == {"Kim": 1, "Push": 1} and r["service"] == 2


@pytest.mark.parametrize(
    "text",
    [
        "2023-12-31 21:15 - INFO: started\n",
        "hello\n12/31/23, 9:15 PM - Kim: hi\n",
        "a,b,c\n1,2,3\n",
        "",
        "\n\n",
        "2023년 12월 31일 오후 9:15, 김 : 카카오톡\n",
        "12/31/23, 9:15 PM Kim: hi\n",
        "\x00\x01\x02",
        "[" * 9000,
        "<html><body>Telegram</body></html>",
        "From the start it was clear.\n",
    ],
)
def test_none_of_the_three(text):
    assert read(text) == {"format": None}


# ------------------------------------------------------------------ mbox
MBOX = (
    b"""\
From kim@a.example Tue Dec 22 10:00:00 2026
From: =?utf-8?B?6rmALCDrr7zsiJg=?= <Kim@A.example>
To: "Lee, Jo" <lee@b.example>,
 park@c.example
Cc: lee@b.example
Date: Tue, 22 Dec 2026 19:00:00 +0900
Content-Type: multipart/mixed; boundary="B"

--B
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: base64

"""
    + base64.b64encode(b"look https://a.example/base64 " * 4)
    + b"""
--B
Content-Type: text/html
Content-Transfer-Encoding: quoted-printable

<a href=3D"https://a.example/ht=
ml">x</a>
--B
Content-Type: application/octet-stream

https://a.example/attachment
--B--

From lee@b.example Wed Dec 23 10:00:00 2026
From: lee@b.example
Date: Wed, 23 Dec 2026 10:00:00 -0000

From here on it is text.
From kim@a.example Tue Dec 22 10:00:00 2026

>From somebody Wed Dec 23 10:00:00 2026
https://a.example/plain
"""
)


@pytest.mark.parametrize("ends", [b"\n", b"\r\n"])
def test_mbox(ends):
    r = read(MBOX.replace(b"\n", ends))
    assert (r["format"], r["messages"], r["zone"]) == ("mbox", 2, "utc")
    assert [(p["value"], p["name"], p["messages"], p.get("received", 0)) for p in r["people"]] == [
        ("lee@b.example", "Lee, Jo", 1, 2),
        ("kim@a.example", "김, 민수", 1, 0),
        ("park@c.example", "", 0, 1),
    ]
    assert items(r) == {
        "https://a.example/base64": 4,
        "https://a.example/html": 1,
        "https://a.example/plain": 1,
    }
    assert (r["first"], r["last"]) == ("2026-12-22T10:00", "2026-12-23T10:00")


def test_mbox_strange_headers():
    r = read(
        b"From - Tue Dec 22 10:00:00 2026\nFrom: \xff\xfe =?no-such?b?AAAA?= <a@b.example>\nDate: never\n"
        b"Content-Type: text/plain; charset=no-such\n\nhttps://a.example/\xff\n\n"
        b"From x@y Tue Dec 22 10:00:00 2026\n" + b"To: " + b"(" * 60_000 + b"\n"
    )
    assert r["messages"] == 2 and people(r) == {"a@b.example": 1} and "first" not in r


# ------------------------------------------------------------------ limits and secrets
def test_only_the_most_frequent(monkeypatch):
    monkeypatch.setattr(_chat, "MAX_ITEMS", 2)
    monkeypatch.setattr(_chat, "MAX_PEOPLE", 1)
    lines = ["https://a.example/1"] * 3 + ["https://a.example/2"] * 2 + ["https://a.example/3"]
    r = read("".join(f"5/13/24, 10:00 - {'Kim' if i else 'Lee'}: {x}\n" for i, x in enumerate(lines)))
    assert items(r) == {"https://a.example/1": 3, "https://a.example/2": 2} and r["items_left"] == 1
    assert people(r) == {"Kim": 5} and r["people_total"] == 2


def test_memory_of_the_lists_is_limited(monkeypatch):
    monkeypatch.setattr(_chat, "MAX_KEYS", 100)
    t = _chat.Tally()
    for i in range(1000):
        t.add("often")
        t.add(f"x{i}")
    assert len(t.counts) <= 100 and t.counts["often"] == 1000 and t.forgotten + len(t.counts) == 1001


def test_stops(monkeypatch):
    chat = "".join(f"5/13/24, 10:00 - Kim: {i}\n" for i in range(10_000))
    monkeypatch.setattr(_chat, "MAX_MESSAGES", 50)
    r = read(chat)
    assert (r["stopped"], r["messages"]) == ("messages", 50)
    monkeypatch.undo()
    r = analyse(io.BytesIO(chat.encode()), time.monotonic() - 1)
    assert r["stopped"] == "seconds" and 0 < r["messages"] < 10_000


def test_no_secrets_and_no_identity_numbers():
    r = read(
        "5/13/24, 10:00 - Kim: https://kim:hunter2pass@intra.example/x\n"
        "5/13/24, 10:00 - Kim: https://intra.example/reset?token=Zk3v9QpL7xW2mN8rT4yB\n"
        "5/13/24, 10:00 - Kim: https://pay.example/?n=4111-1111-1111-1111\n"
        "5/13/24, 10:00 - Lee 900101-1234568: x\n"
        "5/13/24, 10:00 - sk-proj-Zk3v9QpL7xW2mN8rT4yBZk3v: x\n"
    )
    text = json.dumps(r)
    for secret in ("hunter2pass", "Zk3v9QpL7xW2mN8rT4yB", "4111-1111", "1234568"):
        assert secret not in text
    assert (
        items(r)["https://intra.example/"] == 2
        and "https://pay.example/?n=****-****-****-1111" in items(r)
        and r["secrets"] == 3
    )
    assert "Lee 900101-*******" in people(r)


def test_many_bad_messages():
    bad = '{"id":1,"type":"message","text":tru},'
    start = time.monotonic()
    r = read('{"type":"personal_chat","id":1,"messages":[' + bad * 130_000)
    assert r["unreadable"] == 130_000 and time.monotonic() - start < 6


def test_hostile_files_take_linear_time():
    size = 2 << 20
    tg, wa = '{"type":"personal_chat","id":1,"messages":[', "5/13/24, 10:00 - Kim: "
    mail, part = "From a@b Tue Dec 22 10:00:00 2026\n", "Content-Type: multipart/x; boundary=B\n\n"
    for head, unit in (
        (tg, "["),
        (tg, '{"a":'),
        (tg + '"', "\\\\"),
        (tg, '{"id":1,"type":"message","text":tru},'),
        (wa, "a"),
        (wa, "a.a."),
        (wa, "a@a-a.a-a."),
        (wa, "+1 1 1 1"),
        (wa, "https://a(" + ")" * 1500),
        (wa + "가", "010-1234-"),
        (wa + "\n", "1/1/23, 1:0\n"),
        (wa, "\u202e"),
        (mail, mail + "To: " + "<" * 8000 + "\n\n"),
        (mail, mail + "To: " + "," * 8000 + "\n\n"),
        (mail, mail + "From: " + "=?a?q?b?= " * 700 + "\n\n"),
        (mail + part, "--B\nContent-Type: text/html\n\n" + "<style" * 5000 + "\n"),
    ):
        start = time.process_time()
        read(head + unit * (size // len(unit)))
        assert time.process_time() - start < 8, unit[:40]


# ------------------------------------------------------------------ the module
def entity(tmp_path, data: bytes | str, name: str = "result.json") -> Entity:
    p = tmp_path / name
    p.write_bytes(data.encode() if isinstance(data, str) else data)
    return Entity("file", name, attrs={"path": str(p)})


async def test_module(tmp_path):
    ctx, ent = FakeContext(ChatExport), entity(tmp_path, json.dumps(CHAT))
    r = await run_module(ChatExport, ctx, ent)
    assert [x.code for x in r.logs] == ["chat_summary", "chat_period"]
    assert "3 messages, 3 people (Telegram)" in r.logs[0].message
    kim = r.get("account", "telegram:user1")
    assert kim.attrs["display_name"] == "Name 1" and kim.attrs["site"] == "Telegram"
    link = next(x for x in r.relations if x.dst == kim.id)
    assert (link.kind, link.attrs["role"], link.attrs["messages"]) == ("mentions", "participant", 2)
    assert r.get("file", "result.json").attrs["chat_export"]["messages"] == 3
    kept = str([e.to_dict() for e in r.entities]) + str(r.logs) + "".join(map(str, ctx.evidence.values()))
    assert "again, call" not in kept  # no text of a message


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b"just a note", "chat_unsupported"),
        (b"\x00" * 100, "chat_unsupported"),
        (b"", "chat_unsupported"),
        (b"<html>", "chat_unsupported"),
        ("zip", "chat_archive"),
    ],
)
async def test_other_files_are_not_checked(tmp_path, data, code):
    if data == "zip":
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("_chat.txt", WA["iso"] + "0" * 5_000_000)
        data = packed.getvalue()
    r = await run_module(ChatExport, FakeContext(ChatExport), entity(tmp_path, data, "WhatsApp Chat.txt"))
    assert [x.code for x in r.logs] == [code] and not r.entities


async def test_too_large_and_no_result(tmp_path, monkeypatch):
    ent = entity(tmp_path, "x")
    with open(ent.attrs["path"], "r+b") as fh:
        fh.truncate(_chat.MAX_BYTES + 1)
    with pytest.raises(ModuleError, match="too large"):
        await run_module(ChatExport, FakeContext(ChatExport), ent)
    with pytest.raises(ModuleError, match="limits"):  # the child looks again
        await chat_export.analyse_apart(ent.attrs["path"])
    monkeypatch.setattr(chat_export, "TIMEOUT", 0.0)
    with pytest.raises(ModuleError) as e:
        await chat_export.analyse_apart(entity(tmp_path, json.dumps(CHAT)).attrs["path"])
    assert e.value.code == "timeout"


@pytest.mark.parametrize("head", ["가 님과 카카오톡 대화\n[가] [오후 9:15] ", "5/13/24, 10:00 - Kim: "])
def test_words_right_behind_a_link_are_no_part_of_it(head):
    r = read(head + "https://naver.me/abcd비밀번호는hunter2야 https://b.example/%ED%95%9C?a=1입니다\n")
    assert items(r) == {"https://naver.me/abcd": 1, "https://b.example/%ED%95%9C?a=1": 1}


# ------------------------------------------------------------------ one bad mail (1.0.0 E3), long ones (E2)
def _mails(*texts: str) -> bytes:
    return "".join(f"From - Mon Jan  1 00:00:00 2024\n{t}\n\n" for t in texts).encode()


GOOD = "From: Lee <lee@b.example>\nSubject: x\n\nhttps://b.example/1"


def test_a_broken_name_does_not_stop_a_mailbox():
    r = read(_mails(GOOD, "From: =?utf-8?B?QW5uA?= <ann@a.example>\n\nhi", GOOD))
    assert r["messages"] == 3 and people(r) == {"lee@b.example": 2, "ann@a.example": 1}
    assert {p["value"]: p["name"] for p in r["people"]}["ann@a.example"] == "Ann" and r["unreadable"] == 0


def test_a_mail_that_breaks_the_reader_is_counted(monkeypatch):
    def words(value):
        if "bad" in value:
            raise HeaderParseError("x")
        return value
    _chat._few_addresses.cache_clear()
    monkeypatch.setattr(_chat, "_words", words)
    r = read(_mails(GOOD, "From: bad <c@c.example>\n\nhttps://c.example/", GOOD))
    assert r["unreadable"] == 1 and people(r)["lee@b.example"] == 2 and items(r) == {"https://b.example/1": 2}


def test_a_zero_byte_in_a_mailbox():
    assert read(_mails("From: a@a.example\n\nx\0y", GOOD))["messages"] == 2


async def test_what_is_left_out_of_a_mailbox_is_said(tmp_path, monkeypatch):
    many = ", ".join(f"r{i}@example.net" for i in range(900))
    r = read(_mails(f"From: a@a.example\nTo: {many}\n\nhi"))
    assert r["people_total"] == 901 and r["long"] == 0
    monkeypatch.setattr(_chat, "MAX_HEADER", 1000)
    monkeypatch.setattr(_chat, "MAX_PEOPLE", 10)
    r = read(_mails(f"From: a@a.example\nTo: {many}\n\nhi", GOOD))
    assert r["long"] == 1 and all(p["value"].endswith(".example") or p["value"].endswith("example.net")
                                  for p in r["people"])

    async def apart(_path):
        return r
    monkeypatch.setattr(chat_export, "analyse_apart", apart)
    got = await run_module(ChatExport, FakeContext(ChatExport), entity(tmp_path, b"From "))
    codes = {x.code for x in got.logs}
    assert {"partial", "chat_long", "chat_more_people"} <= codes
