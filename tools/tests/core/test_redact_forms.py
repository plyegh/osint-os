"""Many made-up names, numbers and addresses in many forms and sentences: nothing of them is left, in the
text and in the three formats of a report; and a text without them stays readable."""

from __future__ import annotations

import base64
import html
import json
import random
import re
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import quote, unquote

import pytest

from osint_os.core import report
from osint_os.core.case import Case
from osint_os.core.entities import Entity
from osint_os.core.redact import Redactor, labelled_names

ALL = ("phones", "emails", "names")
R = random.Random(7)
KO_FAMILY = (
    "김박최강윤장임한오서신권황안송류홍유고문손배백허남심노하곽성차주우구민진엄채원천방공현함변염여추도석선설"
)
KO_GIVEN = "가나다라민서준윤지아하은도현우예린채원시온율호건태규빈솔별찬결담혁슬겸람"
TITLES = ["", "씨", " 씨", "님", " 님", "군", "양", " 선생님", " 팀장", "대표", " 경위님", "씨네"]
PARTICLES = [
    "",
    "은",
    "는",
    "이",
    "가",
    "을",
    "를",
    "의",
    "에게",
    "에게서",
    "한테",
    "께서는",
    "와",
    "과",
    "랑",
    "이랑",
    "하고",
    "도",
    "만",
    "조차",
    "까지",
    "부터",
    "처럼",
    "보다",
    "만큼",
    "에",
    "에서",
    "으로",
    "로부터",
    "이라고",
    "이라는",
    "라고",
    "이다",
    "입니다.",
    "이었다",
    "였습니다",
    "이며",
    "밖에",
    "마저",
    "이나",
    "인데",
    "에게는",
    "에게도",
    "까지도",
    "이에요",
    ",",
    ".",
    ")",
    "?",
]
KO_FRAMES = [
    "{}",
    "어제 {} 만났다",
    "실종자{} 찾습니다",
    "신고자 {} 진술",
    "({})",
    "이름:{}",
    "“{}”",
    "a={}&b=1",
    "https://x.test/{}/a",
    "메모_{}_1.jpg",
    "2026년 {} 확인",
    "[{}]",
    "보호자{} 연락함",
    "x\n{}\ny",
    "<b>{}</b>",
]
FIRST = "Oliver Amelia Tobias Ingrid Marcus Helena Dmitri Yolanda Quentin Beatrix Anselm Rosalind".split()
LAST = "Hartwell Lindqvist Moreau Castellano Brennan Okonkwo Fitzgerald Vasquez Pemberton Novak".split()
EN_FRAMES = [
    "{}",
    "met {} yesterday",
    "Mr. {} said",
    "{}'s car",
    "({})",
    "by {}, 34",
    "https://x.test/u/{}?a=1",
    "“{}”",
    "name={}&b=1",
    "scan_{}_2.pdf",
    "{}씨에게",
    "x\n{}\ny",
    "{}님은",
    "<i>{}</i>",
]
GIVEN = "민서준윤지아하은도현우예린원시온태건규빈수영진호성희정미경숙"
LOOKS = str.maketrans("aeopcxy", "аеорсху")


def korean_names(n: int) -> list[str]:
    from osint_os.core.redact import _COMMON_KO

    out: list[str] = []
    while len(out) < n:
        size = R.choice((1, 1, 2, 2, 2, 2, 2))
        name = R.choice(KO_FAMILY) + "".join(R.sample(KO_GIVEN, size))
        if name not in _COMMON_KO and name not in out:
            out.append(name)
    return [*out, "남궁민서", "이산", "이지은", "정하윤"]


def letters(name: str) -> str:
    """The letters one by one, as they are typed."""
    from osint_os.core import redact

    out = ""
    for c in name:
        n = ord(c) - 0xAC00
        out += redact._INITIAL[n // 588] + redact._VOWEL[n % 588 // 28] + redact._FINAL[n % 28].strip()
    return out


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


KO_FORMS = {
    "plain": lambda n: n,
    "space": lambda n: f"{n[0]} {n[1:]}",
    "nbsp": lambda n: f"{n[0]}\u00a0{n[1:]}",
    "url": quote,
    "url twice": lambda n: quote(quote(n)),
    "cp949": lambda n: quote(n, encoding="cp949", errors="replace"),
    "%u": lambda n: "".join(f"%u{ord(c):04X}" for c in n),
    "\\u": lambda n: json.dumps(n)[1:-1],
    "entities": lambda n: "".join(f"&#{ord(c)};" for c in n),
    "hex entities": lambda n: "".join(f"&#x{ord(c):x};" for c in n),
    "qp": lambda n: "".join(f"={b:02X}" for b in n.encode()),
    "\\x": lambda n: "".join(f"\\x{b:02x}" for b in n.encode()),
    "nfd": lambda n: unicodedata.normalize("NFD", n),
    "letters": letters,
    "zero width": "\u200b".join,
    "filler": "\u3164".join,
    "filler2": "\u115f".join,
    "base64": b64,
    "tag": lambda n: f"{n[0]}</b> <b>{n[1:]}",
}
EN_FORMS = {
    "plain": lambda a, b: f"{a} {b}",
    "upper": lambda a, b: f"{a} {b}".upper(),
    "lower": lambda a, b: f"{a} {b}".lower(),
    "last first": lambda a, b: f"{b}, {a}",
    "initial": lambda a, b: f"{a} M. {b}",
    "middle": lambda a, b: f"{a} James {b}",
    "short": lambda a, b: f"{a[0]}. {b}",
    "dot": lambda a, b: f"{a}.{b}".lower(),
    "under": lambda a, b: f"{a}_{b}",
    "joined": lambda a, b: a + b,
    "plus": lambda a, b: f"{a}+{b}",
    "url": lambda a, b: quote(f"{a} {b}"),
    "looks": lambda a, b: f"{a} {b}".translate(LOOKS),
    "wide": lambda a, b: "".join(chr(ord(c) + 0xFEE0) if c != " " else c for c in f"{a} {b}"),
    "base64": lambda a, b: b64(f"{a} {b}"),
    "soft": lambda a, b: "\u00ad".join(a) + " " + b,
    "tag": lambda a, b: f"{a}</b> <b>{b}",
}
PHONE_FORMS = {
    "plain": lambda a, b: f"010{a}{b}",
    "dash": lambda a, b: f"010-{a}-{b}",
    "space": lambda a, b: f"010 {a} {b}",
    "dot": lambda a, b: f"010.{a}.{b}",
    "half": lambda a, b: f"010 {a}{b}",
    "middle dot": lambda a, b: f"010·{a}·{b}",
    "bracket": lambda a, b: f"(010) {a}-{b}",
    "code": lambda a, b: f"+82 10-{a}-{b}",
    "code0": lambda a, b: f"+82 (0)10 {a} {b}",
    "0082": lambda a, b: f"0082-10-{a}-{b}",
    "82": lambda a, b: f"8210{a}{b}",
    "url": lambda a, b: f"%2B8210{a}{b}",
    "en dash": lambda a, b: f"010–{a}–{b}",
    "wide": lambda a, b: "".join(chr(ord(c) + 0xFEE0) for c in f"010-{a}-{b}"),
    "spoken": lambda a, b: f"공일공-{a}-{b}",
    "comma": lambda a, b: f"010, {a}, {b}",
    "qp": lambda a, b: "".join(f"={ord(c):02X}" for c in f"010{a}{b}"),
    "under": lambda a, b: f"010_{a}_{b}",
}
PHONE_FRAMES = [
    "{}",
    "전화 {}로",
    "call {} now",
    "tel:{}",
    "({})",
    "https://x.test/?p={}&b=1",
    "a, {}, b",
    "번호는 {}입니다",
    "x\n{}\ny",
]
MAIL_FORMS = {
    "plain": lambda a, h: f"{a}@{h}",
    "upper": lambda a, h: f"{a}@{h}".upper(),
    "url": lambda a, h: f"{a}%40{h}",
    "url twice": lambda a, h: f"{a}%2540{h}",
    "at": lambda a, h: f"{a} (at) {h}",
    "at dot": lambda a, h: f"{a} [at] {h.replace('.', ' [dot] ')}",
    "entity": lambda a, h: f"{a}&#64;{h}",
    "base64": lambda a, h: b64(f"{a}@{h}"),
    "json base64": lambda a, h: b64(json.dumps({"id": 1, "m": f"{a}@{h}"})),
    "hex": lambda a, h: f"{a}@{h}".encode().hex(),
    "qp": lambda a, h: f"{a}=40{h}",
    "wide": lambda a, h: f"{a}＠{h}",
    "looks": lambda a, h: f"{a}@{h}".translate(LOOKS),
    "spaces": lambda a, h: f"{a} @ {h}",
    "golbaengi": lambda a, h: f"{a}(골뱅이){h}",
    "zero width": lambda a, h: f"{a}\u200b@\u200b{h}",
    "%u": lambda a, h: f"{a}%u0040{h}",
}
MAIL_FRAMES = [
    "{}",
    "메일은 {}입니다",
    "write to {}, please",
    "<{}>",
    "https://x.test/?e={}&b=1",
    "mailto:{}",
    "x\n{}\ny",
    "'{}'",
]


def readable(text: str) -> str:
    """Every encoding undone, without what stands between letters, small letters."""
    for _ in range(3):
        text = unquote(html.unescape(re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), text)))
    text = unicodedata.normalize("NFKC", re.sub("[\u200b\u00ad\u3164\u115f]", "", text)).translate(
        str.maketrans("аеорсху", "aeopcxy")
    )
    return re.sub(r"[\W_]+", "", text).lower()


def samples() -> tuple[list[tuple[str, str]], list[tuple[str, str, list[str]]]]:
    """(items, [(what must not be left, how it is written, texts)])"""
    known: list[tuple[str, str]] = []
    out: list[tuple[str, str, list[str]]] = []
    for name in korean_names(26):
        known.append(("person", name))
        for form, write in KO_FORMS.items():
            texts = [f.format(write(name)) for f in KO_FRAMES]
            if form in ("plain", "space", "nbsp"):
                texts += [f"어제 {write(name)}{t}{p} 말했다" for t in TITLES for p in PARTICLES]
            if form == "space" and len(name) == 2:  # "이 산" is also "this mountain"
                texts = [x for x in texts if re.search(r"씨|님|\W이 \W", x)]
            out.append((name, form, texts))
        if len(name) == 3:
            out.append(
                (
                    name[1:] + name[0],
                    "given first",
                    [f"어제 {name[1:]} {name[0]}{t}" for t in ("", "씨가", " 님은", "은")],
                )
            )
    for a, b in [(a, R.choice(LAST)) for a in FIRST]:
        known.append(("person", f"{a} {b}"))
        out += [
            (b.lower(), form, [f.format(write(a, b)) for f in EN_FRAMES]) for form, write in EN_FORMS.items()
        ]
    for listed in (True, False):
        for _ in range(8):
            a, b = str(R.randint(2000, 9999)), str(R.randint(1000, 9999))
            if listed:
                known.append(("phone", f"+8210{a}{b}"))
            out += [
                (a + b, f"phone {form} {listed}", [f.format(write(a, b)) for f in PHONE_FRAMES])
                for form, write in PHONE_FORMS.items()
            ]
            local, host = (
                f"{R.choice(FIRST)}{R.randint(10, 99)}.kx".lower(),
                f"mail{R.randint(1, 9)}.example.com",
            )
            if listed:
                known.append(("email", f"{local}@{host}"))
            out += [
                (
                    local.replace(".", ""),
                    f"mail {form} {listed}",
                    [f.format(write(local, host)) for f in MAIL_FRAMES],
                )
                for form, write in MAIL_FORMS.items()
            ]
    return known, out


KNOWN, SAMPLES = samples()


def left_over(secret: str, texts: list[str], hidden: list[str]) -> list[tuple[str, str]]:
    return [(a, b) for a, b in zip(texts, hidden, strict=True) if secret in readable(b) or a == b]


def test_no_form_in_no_sentence_is_left() -> None:
    red = Redactor(KNOWN, ALL, "ko")
    bad = {
        (s, form): x for s, form, texts in SAMPLES if (x := left_over(s, texts, [red.text(t) for t in texts]))
    }
    assert sum(len(t) for *_, t in SAMPLES) > 40_000
    assert not bad, (sum(map(len, bad.values())), [(k, v[:2]) for k, v in list(bad.items())[:25]])


@pytest.fixture(scope="module")
def full(tmp_path_factory) -> Iterator[Case]:
    """One sentence for every form of every subject, spread over the places a report is made of."""
    case = Case.create(tmp_path_factory.mktemp("forms"), "forms")
    for type_, value in KNOWN:
        case.store.upsert_entity(Entity(type_, value))
    texts = [R.choice(t) for *_, t in SAMPLES for _ in range(2)]
    for i, text in enumerate(texts):
        if i % 3 == 0:
            case.store.add_note("person:이산", text, "cli")
        elif i % 3 == 1:
            case.store.upsert_entity(
                Entity("keyword", f"k{i}", attrs={"text": text, "list": [text, {text: i}]})
            )
        else:
            case.store.upsert_entity(Entity("keyword", f"{i} {text}"))
    case.save_report_draft(
        {
            "summary": "\n".join(texts[:900]),
            "title": "이산 사건",
            "mask": list(ALL),
            "appendix": ["values", "log"],
        }
    )
    yield case
    case.close()


@pytest.mark.parametrize("fmt", ["html", "md", "json"])
def test_nothing_is_left_in_a_report(full: Case, fmt: str) -> None:
    raw = full.report(fmt, lang="ko").read_text()
    text = html.unescape(raw)
    small = readable(raw)
    for type_, value in KNOWN:
        assert value not in text, value
        if type_ == "person" and len(value) == 2:
            continue  # two syllables can meet by chance when everything between is gone
        secret = readable(value.removeprefix("+82").partition("@")[0])
        assert secret not in small, (value, small[max(0, small.index(secret) - 40) :][:90])
        assert b64(value) not in text and value.encode().hex() not in text
    assert len(set(re.findall(r"\[이름 \d+\]", text.replace("\\", "")))) >= 40


# ------------------------------------------------------------------ names nobody has added
@pytest.mark.parametrize(
    "text, names",
    [
        ("이름: 한가람", ["한가람"]),
        ("신고자: 한도윤 (모)", ["한도윤"]),
        ("성명：김 민수", ["김민수"]),
        ("이름: 이지은", ["이지은"]),
        ("성별: 여 이름: 박지은 나이: 23", ["박지은"]),
        ("보호자: 모친 한도윤 010-1234-5678", ["한도윤"]),
        ("신고자 (관계): 한도윤씨", ["한도윤"]),
        ("Name: HAN GARAM", ["HAN GARAM"]),
        ("Reported by: Jane van Dyke, 41", ["Jane van Dyke"]),
        ("Name of missing person: Owain Hughes, 19", ["Owain Hughes"]),
        ('From: "John Smith" <a@b.kr>', ["John Smith"]),
        ("텔레그램: @garam_h", ["garam_h"]),
        ("이름: 남궁민수", ["남궁민수"]),
        ("파일 이름: 한가람.jpg", []),
        ("File name: Foo Bar", []),
        ("보호자: 전화로 연락함", []),
        ("보호자: 모친 이지은", ["이지은"]),
        ("이름: 미상", []),
        ("Name: unknown", []),
        ("Owner: Adobe Photoshop", []),
        ("성명: 없음", []),
        ("작성자: 조사팀", []),
        ("the name of the place", []),
        ("login: required", []),
        ("handle: with care", []),
        ("계정: 없음", []),
        ("telegram: mark", ["mark"]),
    ],
)
def test_names_behind_a_label(text: str, names: list[str]) -> None:
    assert [n for _, n in labelled_names(text)] == names


def test_names_in_documents_notes_and_files_are_hidden_everywhere(tmp_path: Path, cfg) -> None:
    with Case.create(tmp_path / "cases", "u", config=cfg) as case:
        s = case.store
        s.upsert_entity(
            Entity(
                "file",
                "form.pdf",
                trust="analyst",
                attrs={
                    "fields": {"이름": "한가람", "신고자": "한도윤", "Name": "HAN GARAM"},
                    "text": "이름: 한가람\n담당: 오태건 경위",
                },
            )
        )
        s.upsert_entity(
            Entity(
                "image", "a.jpg", attrs={"exif": {"Artist": "Helena Lindqvist"}, "ocr_text": "성명: 문서린"}
            )
        )
        s.upsert_entity(
            Entity(
                "account",
                "https://github.com/hiddenhandle99",
                attrs={
                    "username": "hiddenhandle99",
                    "display_name": "Quentin Novak",
                    "url": "https://github.com/hiddenhandle99",
                },
            )
        )
        s.upsert_entity(Entity("account", "github:otherhandle7"))
        s.add_note(
            "file:form.pdf",
            "목격자: 유하람. 한가람씨에게 연락, 한도윤에 대해 조사, Garam Han, "
            "문서린 오태건 유하람은 Q. Novak "
            "helena.lindqvist hiddenhandle99 otherhandle7",
            "cli",
        )
        for fmt in ("html", "md", "json"):
            small = readable(
                case.report(
                    fmt,
                    options={"mask": ["names"], "appendix": ["values", "log"], "summary": "한가람과 한도윤"},
                ).read_text()
            )
            for name in (
                "한가람",
                "한도윤",
                "hangaram",
                "garamhan",
                "오태건",
                "문서린",
                "유하람",
                "lindqvist",
                "novak",
                "hiddenhandle",
                "otherhandle",
            ):
                assert name not in small, (fmt, name)


# ------------------------------------------------------------------ what must stay
def test_ordinary_text_stays_readable() -> None:
    """The share of words that are hidden without need, with 46 and with 340 names in the case."""
    texts: list[str] = [w for words in report.WORDS.values() for w in words]

    def walk(v) -> None:
        if isinstance(v, str):
            texts.append(v)
        for x in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
            walk(x)

    for path in sorted((Path(report.__file__).parent.parent / "guides").glob("*.json")):
        walk(json.loads(path.read_text()))
    words = sum(len(t.split()) for t in texts)
    assert words > 5_000
    r = random.Random(3)
    more = [
        (
            "person",
            r.choice(KO_FAMILY)
            + "".join(r.sample(GIVEN, 2)),
        )
        for _ in range(300)
    ]
    for known, limit in ((KNOWN, 0.001), ([*KNOWN, *more], 0.003)):
        red = Redactor(known, ALL)
        hidden = sum(len(re.findall(r"\[(?:name|phone|e-mail) \d+\]", red.text(t))) for t in texts)
        assert hidden / words <= limit, (hidden, words)


def test_other_words_of_two_syllables() -> None:
    known = [("person", n) for n in ("이산", "이상", "지수", "한국", "문서")]
    same = "부이산물 한국어 한국인 지수함수 주가지수 이상한 문서화 전문서적 이상하고"
    assert Redactor(known, ALL).text(same) == same
    got = Redactor(known, ALL, "ko").text("이상씨가 지수님께 한국 형사 문서씨는 이산가족")
    assert got == "[이름 1]씨가 [이름 2]님께 [이름 3] 형사 [이름 4]씨는 [이름 5]가족"  # not clear: hidden


# ------------------------------------------------------------------ account names that are also words
WORDS = [("username", "mark"), ("username", "news"), ("username", "sunny"), ("username", "price")]


@pytest.mark.parametrize(
    "text",
    [
        "t.me/mark", "see x.com/mark, please", "(instagram.com/sunny)", "https://t.me/s/mark",
        "https://mark.tumblr.com/",
        "mark.github.io", "mark님", "mark씨에게", "mark에게", "mark#1234", "아이디는 sunny",
        "인스타 sunny", "telegram: mark",
        "x.com/mark에서",
    ],
)  # fmt: skip
def test_account_that_is_a_word_is_hidden_where_it_is_clear(text: str) -> None:
    out = Redactor(WORDS, ["names"], "en").text(text)
    assert "[name 1]" in out and "mark" not in out and "sunny" not in out


@pytest.mark.parametrize(
    "text",
    [
        "mark the place", "https://news.naver.com/a", "Instagram news today", "price: 30", "a sunny day",
        "1/2 mark", "example.com/news",
        "and/or mark", "breaking-news/2024",
    ],
)  # fmt: skip
def test_the_word_itself_stays(text: str) -> None:
    assert Redactor(WORDS, ["names"], "en").text(text) == text
