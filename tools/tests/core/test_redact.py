"""Hiding phones, e-mail addresses and names: every form of a known value goes, ordinary words stay."""
from __future__ import annotations

import hashlib
import json
import time
import unicodedata
from urllib.parse import quote

import pytest

from osint_os.core.redact import MaskTimeout, Redactor

ALL = ("phones", "emails", "names")


def hide(text: str, *known: tuple[str, str], mask=ALL, lang: str = "en") -> str:
    return Redactor(known, mask, lang).text(text)


@pytest.mark.parametrize("text", [
    "+821012345678", "010-1234-5678", "01012345678", "010 1234 5678", "010.1234.5678", "(010) 1234-5678",
    "+82 10-1234-5678", "+82-(0)10-1234-5678", "0082 10 1234 5678", "82-10-1234-5678", "tel:+82-10-1234-5678",
    "%2B82%2010-1234-5678", "%252B821012345678", "０１０－１２３４－５６７８", "010\u200b1234\u200b5678",
    "010 - 1234 - 5678",
    "0 1 0 1 2 3 4 5 6 7 8", "010_1234_5678", "010/1234/5678", "&#48;10-1234-5678", "٠١٠-١٢٣٤-٥٦٧٨",
    "010\\n1234\\n5678", "+82\u00a010\u20111234\u20115678"])
@pytest.mark.parametrize("known", ["+821012345678", "01012345678", "821012345678"])
def test_one_phone_number_in_all_its_forms(text: str, known: str) -> None:
    for around in ("{}", "call {} now", "전화{}번", "https://wa.me/{}?text=hi", "photo_{}.jpg", "[{}]"):
        assert hide(around.format(text), ("phone", known)) in (
            around.format("[phone 1]"), around.format("tel:[phone 1]")), (around, text)


@pytest.mark.parametrize("known, text", [
    ("+12025550143", "(202) 555-0143"), ("+12025550143", "1-202-555-0143"), ("2025550143", "+1 202.555.0143"),
    ("+442079460958", "020 7946 0958"), ("02079460958", "+44 (0)20 7946 0958"), ("+390612345678",
                                                            "06 1234 5678"),
    ("+201001234567", "201001234567"), ("+4930123456", "030/123456")])
def test_numbers_of_other_countries(known: str, text: str) -> None:
    assert hide(f"x {text}, y", ("phone", known)) == "x [phone 1], y"


def test_phones_nobody_has_added() -> None:
    for text in ("010-9876-5432", "+44 20 7946 0958", "(202) 555-0143", "202-555-0143", "02-123-4567",
                 "https://wa.me/821098765432", "031) 123-4567", "Tel. 030 1234567", "휴대폰: 1588-12345"):
        assert "[phone 1]" in hide(text) and not any(c.isdecimal() for c in hide(text).replace("[phone 1]",
                                                            "")), text
    assert Redactor([], ALL).tree({"phone": "030 1234567", "n": 1}) == {"phone": "[phone 1]", "n": 1}
    assert Redactor([], ALL).tree({"label": "연락처", "value": "1588 1234", "group": "contact"})[
        "value"] == "[phone 1]"
    # a number in one form, the same number in another one
    got = hide("010-9876-5432 = +82 10 9876 5432 = wa.me/821098765432")
    assert got == "[phone 1] = [phone 1] = wa.me/[phone 1]"


@pytest.mark.parametrize("text", [
    "2026-12-25 01:16:33Z", "1766625393", "1766625393.123", "192.168.10.12", "8.8.8.0/24", "123-45-67890",
    "37.566535,126.977969", "+37.566535,-126.977969", "CVE-2024-12345678", "HTTP/1.1 200 1234 5678",
    "2024-12-25 2024-12-26", "20241225101112", "v10.0.19045.3803", "1,234,567,890", "AS15169",
    "MMSI 440123456",
    "3f2504e0-4f89-11d3-9a0c-0305e82c3301", hashlib.sha256(b"1").hexdigest(),
    "0x52908400098527886E0F7030069857D2E4169EE7",
    "size 010 KB, 1234 files", "ISBN 978-89-01-12345-6", "1920x1080", "2026-12-25T10:16:33+09:00",
    "GTM-K1012345", "+1952-03-11T00:00:00Z"])
def test_other_numbers_stay(text: str) -> None:
    assert hide(text, ("phone", "+821012345678"), ("phone", "12345"), ("username", "24"), ("username",
                                                            "ab12")) == text


def test_known_number_inside_a_longer_one_stays() -> None:
    sha = "ab" + "01012345678" + "c" * 51
    for text in (f"99{'01012345678'}", "010123456789", sha):
        assert hide(text, ("phone", "+821012345678")) == text


@pytest.mark.parametrize("text", [
    "john.doe@example.com", "John.Doe@Example.COM", "john.doe%40example.com", "john%2Edoe%2540example.com",
    "john.doe&#64;example.com", "john.doe&#x40;example.com", "john.doe\\u0040example.com",
    "john.doe @ example.com",
    "john.doe (at) example (dot) com", "john.doe[at]example[.]com", "john.doe at example dot com",
    "ｊｏｈｎ.doe＠example.com", "john.\u200bdoe@example.com", "john.doe | example.com",
    "john.doe&commat;example.com"])
def test_one_address_in_all_its_forms(text: str) -> None:
    for around in ("{}", "to <{}>, please", "https://x.test/?q={}&n=1", "mailto:{}", "메일은 {}입니다",
                   "'{}'"):
        assert hide(around.format(text), ("email", "john.doe@example.com")) == around.format("[e-mail 1]")


def test_addresses_nobody_has_added_and_hashes() -> None:
    assert hide("a.b+c@mail.example.co.kr, X@Y.org") == "[e-mail 1], [e-mail 2]"
    assert hide("ann (at) example (dot) org, ann@example.org") == "[e-mail 1], [e-mail 1]"
    known = ("email", "john.doe@example.com")
    for algo in ("md5", "sha1", "sha256"):
        h = hashlib.new(algo, b"john.doe@example.com").hexdigest()
        assert hide(f"https://gravatar.com/avatar/{h}?s=80",
                    known) == "https://gravatar.com/avatar/[e-mail 1]?s=80"
        assert hide(h.upper(), known) == "[e-mail 1]"
    for text in ("john.doe.example.com", "example.com", "react@18.2.0", "meet @ example", "@example",
                 "a @ b"):
        assert hide(text, known) == text


@pytest.mark.parametrize("text", [
    "김민수", "김민수씨가", "실종자김민수", "김 민수", "김 민 수", "김-민-수", quote("김민수"),
    quote(quote("김민수")),
    unicodedata.normalize("NFD", "김민수"), quote(unicodedata.normalize("NFD", "김민수")),
    quote("김민수", encoding="cp949"),
    "\\uae40\\ubbfc\\uc218", "&#44608;민수", "김\u200b민수", "민수 김", "김민수_사진.jpg",
    "KakaoTalk_김민수(1).png"])
def test_korean_name(text: str) -> None:
    left = "김민수김 민 수" + unicodedata.normalize("NFD", "김민수")
    for around in ("{}", "어제 {} 봤다", "https://x.test/{}/a"):
        got = hide(around.format(text), ("person", "김민수"), lang="ko")
        assert got.count("[이름 1]") == 1 and not set(got) & set(left) - {" ", "이", "름"}, got
        assert "%" not in got and "\\" not in got


@pytest.mark.parametrize("name, text", [
    ("이상", "3개 이상한 일, 그 이상이면"), ("지수", "주가지수, 지수함수"), ("한국", "한국어 한국인"),
    ("이용", "이용하다가 이용자"),
    ("Ann Lee", "Annlee said an needle"), ("Marian", "Maria N. and marians"), ("Doe", "does doe-eyed"[:4]),
    ("Theresa", "there sat, the resa"), ("Mark", "mark the place, a benchmark, marketing"),
    ("May", "it may rain"),
    ("John Smith (CEO)", "the CEO"), ("홍길동 (대표)", "대표 번호"), ("Dr. Who Ever", "Dr. No")])
def test_words_that_only_look_like_the_name_stay(name: str, text: str) -> None:
    got = hide(text, ("person", name))
    if name == "이상":            # the word itself cannot be told from the name
        assert got == "3개 이상한 일, 그 이상이면"
    elif name == "Ann Lee":
        assert got.endswith("said an needle")
    else:
        assert got == text


@pytest.mark.parametrize("text", [
    "John Smith", "JOHN SMITH", "john.smith", "Smith, John", "Smith John", "john_smith_cv.pdf", "JohnSmith",
    "photosofjohnsmith2024", "John%20Smith", "John+Smith", "J o h n S m i t h", "Jöhn Smith", "John\nSmith"])
def test_latin_name(text: str) -> None:
    got = hide(text, ("person", "Mr. John Smith"))
    assert "[name 1]" in got and "smith" not in got.lower() and "john" not in got.lower(), got


def test_names_in_other_scripts_and_parts() -> None:
    known = ("person", "김민수 (Kim Min-su)")
    assert hide("김민수, KIM MINSU, min-su_kim.jpg", known) == "[name 1], [name 1], [name 1].jpg"
    assert hide("José GARCÍA; jose garcia", ("person", "José García")) == "[name 1]; [name 1]"
    assert hide("我是王伟。", ("person", "王伟")) == "我是[name 1]。"
    assert hide("Иван Петров, Петров Иван", ("person", "Иван Петров")) == "[name 1], [name 1]"
    assert hide("John Allen Smith / John Smith", ("person", "John Allen Smith")) == "[name 1] / [name 1]"
    assert hide("Mark was here, MARK, mark it", ("person", "Mark")) == "[name 1] was here, [name 1], mark it"


def test_usernames() -> None:
    k = ("username", "john_doe")
    assert hide("https://x.com/john_doe/status/1 @John_Doe john%5Fdoe xjohn_doe2", k).count("[name 1]") == 4
    assert hide("John Doe, johndoe", k) == "John Doe, johndoe"
    m = ("username", "news")
    assert hide("the news of today, news.example.com/news", m) == "the news of today, news.example.com/news"
    assert hide("@news and username:news, https://x.com/news?a=1", m) == (
        "@[name 1] and username:[name 1], https://x.com/[name 1]?a=1")
    assert hide("news", m) == "[name 1]"
    a = ("username", "a")
    assert hide("a house, https://t.me/a", a) == "a house, https://t.me/[name 1]"
    assert hide("benchmarker bench", ("username", "bench")) == "benchmarker [name 1]"
    assert hide("_x9_ is _x9_", ("username", "_x9_")) == "[name 1] is [name 1]"
    assert hide("___", ("username", "___")) == "[name 1]"


def test_a_cut_text_does_not_show_the_beginning() -> None:
    assert hide("it was john.do…", ("email", "john.doe@example.com")) == "it was [e-mail 1]…"
    assert hide("김민…", ("person", "김민수")) == "[name 1]…"
    assert hide("call 010-1234-5…", ("phone", "+821012345678")).endswith("[phone 1]…")
    assert "john" not in hide("x" * 486 + " john.doe@exam…", ("email", "john.doe@example.com"))


def test_overlaps_and_numbers_of_the_words() -> None:
    known = [("person", "John Doe"), ("person", "Doe Smith"), ("username", "john.doe"),
             ("email", "john.doe@example.com")]
    assert hide("John Doe Smith", *known) == "[name 1]"
    r = Redactor(known, ["names"])
    assert r.text("john.doe@example.com") == "[name 1]@example.com"
    r = Redactor(known, ["emails"])
    assert r.text("John Doe <john.doe@example.com>") == "John Doe <[e-mail 1]>"
    assert Redactor(known, []).text("John Doe") == "John Doe"
    assert hide("a@b.kr c@d.kr a@b.kr", lang="ko") == "[이메일 1] [이메일 2] [이메일 1]"


def test_nested_data() -> None:
    r = Redactor([("phone", "+821012345678"), ("person", "김민수"), ("username", "type")], ALL)
    data = {"type": "person", "id": "person:김민수", "status": "open", "module": "person.phone",
            "attrs": {"김민수": 1, "010-1234-5678": 2, "82 10 1234 5678": 3, "number": 821012345678,
                      "seen": [1766625393, True, None, 1.5, ("김민수",)]}}
    got = r.tree(data)
    assert got == {"type": "person", "id": "person:[name 1]", "status": "open", "module": "person.phone",
                   "attrs": {"[name 1]": 1, "[phone 1]": 2, "[phone 1] (2)": 3, "number": "[phone 1]",
                             "seen": [1766625393, True, None, 1.5, ("[name 1]",)]}}
    assert r.tree({"module": "person.김민수", "kind": "module.김민수"}) == {
        "module": "person.[name 1]", "kind": "module.[name 1]"}


def test_every_text_survives_and_hostile_ones_are_fast() -> None:
    names = [("username", "a" * n + "b") for n in range(1, 64)] + [("person", "a " * n + "c")
                                                            for n in range(1, 60)]
    r = Redactor([*names, ("phone", "+821012345678"), ("email", "x@y.kr"), ("person", "()"), ("person",
                                                            "\u0301")], ALL)
    begin = time.monotonic()
    for text in ("a" * 100_000, "@" * 100_000, "a@" * 50_000, "0-" * 50_000, "%" * 100_000, "%41" * 30_000,
                 "&amp;" * 20_000,
                 "\\" * 100_000, "[at" * 30_000, "(" * 100_000, " " * 100_000, "010-" * 25_000, "\ud800",
                 "\0", "&#0;", "&#1114112;",
                 "&#99999999999;", "\\ud83d", "%F0%9F", "İıßŉ", "ᄀ" * 1000, "\u0301" * 1000):
        r.text(text)
    assert time.monotonic() - begin < 20
    many = [("person", f"Person Number{i}") for i in range(20_000)]
    begin = time.monotonic()
    r = Redactor(many, ALL)
    assert r.text("x Person Number19999 y") == "x [name 1] y"
    assert time.monotonic() - begin < 10
    json.dumps(r.tree({"a": ["\ud800"]}))


def test_one_subject_in_several_fields() -> None:
    r = Redactor([("person", "John Doe"), ("person", "김민수"), ("phone", "+821012345678"),
                  ("email", "john.d@example.com")], ALL)
    assert r.tree({"last_name": "Doe", "id": 7, "first_name": "John"}) == {
        "last_name": "[name 1]", "id": 7, "first_name": "[name 1]"}
    assert r.tree([["John", "Doe"], ["010", "1234", "5678"], ("김", "민수")]) == [
        ["[name 1]", "[name 1]"], ["[phone 1]"] * 3, ("[name 2]", "[name 2]")]
    assert r.tree({"local_part": "john.d", "host": "example.com"}) == {
        "local_part": "[e-mail 1]", "host": "[e-mail 1]"}
    assert r.tree({"givenName": "John", "x": "John"}) == {"givenName": "[name 1]", "x": "John"}
    assert r.tree(["02", "987", "6543"]) == ["[phone 2]"] * 3        # nobody has added it
    assert r.tree(["10", "20", "30"]) == ["10", "20", "30"]


@pytest.mark.parametrize("key", ["phone_number", "contact_phone", "phoneNumber", "mobilePhone", "tel-no",
                                 "전화번호", "homePhones"])
def test_fields_for_phone_numbers(key: str) -> None:
    for value in ("2125551234", 2125551234, "212 555 1234"):
        assert Redactor([], ALL).tree({key: value}) == {key: "[phone 1]"}
    for other in ("telegram_id", "telemetry", "cellar", "id"):
        assert Redactor([], ALL).tree({other: "2125551234"}) == {other: "2125551234"}


@pytest.mark.parametrize("value, texts", [
    ("github:hiddenhandle99", [
        "github:hiddenhandle99", "https://github.com/hiddenhandle99", "@HiddenHandle99", "hiddenhandle99씨"]),
    ("https://github.com/hiddenhandle99", ["https://github.com/hiddenhandle99/repo", "hiddenhandle99"]),
    ("https://www.reddit.com/user/hiddenhandle99/", ["u/hiddenhandle99"]),
    ("https://x.test/profile.php?id=hiddenhandle99", ["hiddenhandle99"]),
    ("https://hiddenhandle99.tumblr.com/", ["https://hiddenhandle99.tumblr.com/post/1"]),
    ("https://x.com/news", ["https://x.com/news", "username: news", "login news", "@news"]),
    ("github:mark", ["github:mark", "username: mark", "https://github.com/mark"])])
def test_accounts(value: str, texts: list[str]) -> None:
    r = Redactor([("account", value)], ALL)
    for text in texts:
        got = r.text(text)
        assert "[name 1]" in got and "hidden" not in got.lower() and not got.endswith(("news", "mark")), got
    assert r.text("good news, mark it, a repo on github") == "good news, mark it, a repo on github"


def test_so_many_names_that_nobody_can_tell_are_hidden_fast() -> None:
    """200 seconds before: every length of the same letter, and a long text of it."""
    r = Redactor([("person", "a" * n) for n in range(1, 400)], ["names"])
    begin = time.monotonic()
    assert "a" not in r.text("a" * 20_000).replace("name", "")
    r.text("a " * 10_000)
    assert time.monotonic() - begin < 20
    with pytest.raises(MaskTimeout, match="no file"):
        Redactor([("person", "a")], ALL, seconds=-1)
    late = Redactor([("person", "John Doe")], ALL)
    late._until = 0
    with pytest.raises(MaskTimeout):
        late.tree({"a": ["x"]})


# ------------------------------------------------------------------- D1 of 0.9.0: hashes and cut texts
def cut_redactor(lang: str = "en") -> Redactor:
    return Redactor([("email", "gildong.hong@example.com"), ("phone", "+821012345678"),
                     ("person", "Hong Gildong"), ("person", "홍길동"), ("username", "gdhong77"),
                     ("person", "Mark Hope")],
                    ["phones", "emails", "names"], lang)


def test_a_hash_that_a_check_made_of_a_hidden_address() -> None:
    import hashlib
    mail, other = b"gildong.hong@example.com", "a" * 64
    sha, md5 = hashlib.sha256(mail).hexdigest(), hashlib.md5(mail).hexdigest()      # noqa: S324
    out = cut_redactor().tree({"gravatar": {"sha256": sha, "md5": md5}, "sha256": other, "run_id": "b" * 32,
                               "source": md5, "text": f"…{sha[20:]} and {sha[:30]}…"})
    assert sha[20:] not in str(out) and md5 not in str(out) and sha[:30] not in str(out)
    assert out["gravatar"] == {"sha256": "[e-mail 1]", "md5": "[e-mail 1]"}
    assert (out["sha256"], out["run_id"]) == (other, "b" * 32)
    phones = Redactor([("email", mail.decode())], ["phones"], "en")
    assert phones.tree({"sha256": sha}) == {"sha256": sha}


@pytest.mark.parametrize("secret", ["010-1234-5678", "+82 10 1234 5678", "Hong Gildong", "Gildong Hong",
                                    "홍길동", "gildong.hong@example.com", "gdhong77", "02-987-6543"])
@pytest.mark.parametrize("accent", ["", "é "])
def test_a_text_that_begins_or_ends_in_the_middle_of_it(secret: str, accent: str) -> None:
    def rest(part: str) -> int:
        return sum(c.isalnum() for c in part)

    least = 2 if secret == "홍길동" else 5 if secret.startswith("02") else 4
    for n in range(1, len(secret)):
        head, tail = secret[:n], secret[n:]
        if rest(tail) >= least:
            for after in (" " + accent + "came", ".", ""):
                assert tail.strip(" -@.") not in cut_redactor().text(f"…{tail}{after}"), tail
        if rest(head) >= least + (secret[0] in "0+"):
            for before in (accent + "saw ", "", "…"):
                assert head.strip(" -@.") not in cut_redactor().text(f"{before}{head}…"), head


def test_words_beside_a_cut_that_are_nobody_stay() -> None:
    red = cut_redactor()
    for text in ("…and then he left the house", "…2024 was a good year", "please mark…", "…hope so",
                 "길을 갔다…", "…12월 24일", "0.12345…", "…ding 12-24", "2024-12-24…", "John came…"):
        assert red.text(text) == text
    assert red.text("…길동이가 왔다") == "…[name 1]이가 왔다"
    assert red.text("We saw Mark…") == "We saw [name 2]…"


def test_base64_that_is_cut() -> None:
    import base64
    word = base64.b64encode(b"mail gildong.hong@example.com now").decode()
    for n in range(1, 12):
        assert word[n:] not in cut_redactor().text("…" + word[n:]), n
        assert word[:-n] not in cut_redactor().text(word[:-n] + "…"), n


def test_no_text_makes_hiding_fail() -> None:
    import random
    r, red = random.Random(7), cut_redactor()       # noqa: S311
    bits = ["Hong", "Gildong", "홍길", "길동", "gildong.hong@example.com", "010-1234-5678", "…", " ", "Mark",
            "Hope", "%20", "&amp;", "\\u00e9", "é", "ᄒ", "@", ".", "\ud800", "İ", "\u200b", "=ED=99=8D",
            "Mr.", "J.", "1"]
    for _ in range(4000):
        text = "".join(x[r.randrange(len(x)):] if r.random() < .3 else x
                       for x in r.choices(bits, k=r.randrange(9)))
        for t in (text, "…" + text, text + "…"):
            red.tree({"a": t, "sha256": t, "phone": t, "name": t})


@pytest.mark.parametrize("text", [
    "(Error for jane.doe@exampl…), so nothing",
    "Jane Do… 0123.jpg", "saw Jane Do…\nand left", 'he said "Jane Do…" then',
    "call 010-1234-5…, please",
    "a …ane Doe b", "x …-1234-5678 y", "x …ne.doe@example.com y"])
def test_a_cut_value_in_the_middle_of_a_text(text):
    out = hide(text, ("email", "jane.doe@example.com"), ("person", "Jane Doe"), ("phone", "+821012345678"))
    assert "[" in out and not any(x in out for x in ("Do…", "ane", "ne.doe", "1234", "exampl")), out
