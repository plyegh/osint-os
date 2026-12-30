"""Hides phone numbers, e-mail addresses and names in everything a report is made of (contract G3, ``mask``).

``Redactor(known, mask, lang).tree(data)`` replaces every occurrence with a numbered word: ``[phone 1]``,
``[e-mail 2]``, ``[name 3]``; the same subject has the same number, so relations stay readable.

* Phones and e-mail addresses: the items of the case in any way of writing (national, international, with
  other separators, percent-encoded, full-width digits, ``name (at) host``), and what has the clear form
  of one.
* Names: the values of ``person``, ``username`` and ``account`` items and what ``labelled_names`` finds behind
  a word like "Name:"; the family name first or last, joined or apart, with a middle name or an initial.
  A name in another script, a nickname or the given name alone is not known here.

Somebody relies on this to protect a person: where it is not clear whether a hit is the person or another
word, it is hidden. When the time is up there is ``MaskTimeout`` and no text at all.

How it finds them: the text is folded (percent and HTML escapes read, case, accents and invisible characters
dropped) with a map back to the original, then only its letters and digits are compared with those of the
known values; the characters between and around a hit decide whether it is one. Words that also mean something
else ("mark", "news") are hidden where they stand for the person only, see ``_COMMON``.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import html
import re
import time
import unicodedata
from bisect import bisect_left
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from itertools import count
from typing import Any
from urllib.parse import unquote, urlsplit

from .detect import _DASH, INVISIBLE
from .entities import ENTITY_TYPES, LEVEL_ORDER, RELATION_KINDS
from .errors import MaskTimeout

LABELS = {"phone": ("phone", "전화"), "email": ("e-mail", "이메일"), "name": ("name", "이름")}
_KIND_OF = {"phone": "phones", "email": "emails", "person": "names", "username": "names",
            "account": "names"}
_KEY = 4                        # characters of a value that are looked up first
_LONGEST = 100                  # characters of a value that are looked up, the rest is compared
_CACHED = 50_000
_TRIES = 32                     # known values looked at for one place; none of so many is clear: hidden
SECONDS = 300.0                 # for one report

# --------------------------------------------------------------------------- words that are not hidden
# Fixed words of our own records, in the fields and keys where they stand.
_OURS = frozenset(ENTITY_TYPES | RELATION_KINDS | LEVEL_ORDER.keys()) | frozenset("""
open confirmed rejected check info warning error debug ok partial cancelled interrupted running
nothing_to_run nothing found not_checked failed added removed changed untrusted analyst run note evidence
module.start module.finish module.error module.skip input cli gui system phones emails names summary
findings unchecked notes changes method values log contact date place person direct tor tor-strict
missing damaged unsupported id offline blocked rate_limited timeout needs_key not_installed bad_input
no_result private_not_sent list_missing list_damaged list_unsupported text_too_long name_too_common
incomplete local proxy unknown stopped empty_answer
not_a_name_there other_site recent_only chat_unsupported chat_archive
shared_certificate business_invalid business_not_asked
""".split())
_FIELDS = frozenset("type kind status severity trust level level_max module source sources actor action code "
                    "reason outcome group sha256 number run_id sections appendix mask modules".split())
_FIXED = re.compile(r"(?:infra|person|media)\.[a-z0-9_]+|E[0-9]+|[0-9a-f]{16}|[0-9a-f]{32}|[0-9a-f]{64}")
# Names and account names that are also words: "Mark", "news". Hidden as "Mark" (a person), "@news",
# "username:news", "x.com/news" and where the text is nothing else, but not in "mark the place".
_COMMON = _OURS | frozenset("""
the and for you are was not but all any can had her his one our out who did its let she too use may will
mark grace hope faith joy rose lily ivy bill bob rob jack frank art gene dean dale glen brook lane hill
rich grant chase drew miles pat sue ray jay guy max summer autumn april june august sunny young long king
price page park woods stone wood brown black white green gray grey bell cook baker smart strong best love
star sky ocean river lake admin administrator root user users guest test tests testing demo info help
support contact sales news mail email web www site home blog shop store pages post posts photo photos
image images video videos file files map maps data link links http https html json api app apps com org
net me my new old name names phone number address team staff office service services official public
private group world city country korea seoul japan china unknown none null true false yes no text title
author report case item value key list time dates place places state
""".split())
# Korean words of two syllables that begin like a name. As the name of a person they are hidden where a title,
# a particle or nothing follows, not inside a longer word.
_COMMON_KO = frozenset("""
이상 이유 이번 이것 이후 이전 이용 이해 이동 이름 이미 이제 이틀 이런 이렇 이란 이다 이나 이라 이고 이며
이지 이면 이때 이내 이하 이익 이사 이웃 이야 이메 이신 이든 이든지 이루 이르 이달 이쪽 이체 이력 이중 이의
정도 정보 정상 정말 정확 정리 정부 정치 정책 정기 정식 정원 정지 정오 정답 정문 정면 정해 정한 조사 조금
조건 조정 조회 조직 조치 조용 조언 조심 조합 조작 조선 주소 주인 주장 주의 주요 주로 주변 주말 주문 주민
주식 주제 주기 주차 주택 주간 주세 주는 지금 지역 지난 지도 지원 지정 지수 지하 지방 지갑 지나 지속 지시
지식 지점 지표 지출 지불 지키 지우 지켜 지워 지낸 전화 전체 전부 전문 전송 전국 전달 전자 전혀 전에 전날
전원 전시 전후 전용 전환 신고 신문 신호 신분 신청 신규 신용 신원 신뢰 신체 신속 신경 서울 서로 서류 서비
서버 서명 서쪽 서식 서면 서는 안전 안내 안녕 안에 안쪽 안정 안의 안심 오전 오후 오늘 오류 오래 오른 오직
오면 오는 오히 유명 유지 유형 유리 유일 유사 유출 유용 유의 유효 유튜 고정 고객 고급 고려 고유 고장 고소
고발 고향 고속 고르 고른 고를 문자 문의 문제 문서 문화 문장 문구 문자열 손님 손해 손으 배경 배달 배송 배우
배포 배치 배터 백업 백만 백신 허용 허가 허위 남은 남성 남쪽 남자 남긴 남아 남는 남을 노력 노출 노트 노선
하나 하는 하지 하면 하고 하기 하루 하여 하위 하게 하며 하세 하시 하던 하다 하도 하셨 성별 성명 성공 성인
성과 성능 성격 차이 차량 차단 차례 차트 차지 차가 우리 우선 우편 우측 우연 구분 구성 구조 구매 구체 구역
구독 구글 구하 구한 구입 구간 민간 민원 류의 나라 나이 나중 나머 나온 나오 나는 나와 나올 나쁜 나눈 진행
진실 진짜 진단 진술 진위 엄마 원래 원본 원인 원문 원하 원격 원칙 원의 천만 천천 방문 방법 방향 방금 방송
방지 방식 공개 공식 공유 공공 공격 공간 공동 공원 공항 공통 공지 공인 공무 현재 현장 현지 현금 현황 현상
함께 함수 변경 변화 변호 변동 변환 추가 추적 추정 추측 추천 추출 도구 도메 도시 도로 도착 도움 도서 도중
도와 소개 소유 소속 소식 소셜 소리 소스 소문 소액 소재 석방 선택 선박 선생 선수 선명 선원 선거 선물 설명
설정 설치 마지 마을 마음 마다 마세 마치 마감 길이 길을 길게 길에 연결 연락 연도 연구 연령 연속 위치 위험
위해 위조 위의 위쪽 위반 위성 위에 위로 위한 표시 표현 표준 표면 표로 표를 명단 명령 명확 명의 명예 기록
기본 기간 기준 기사 기관 기능 기타 기기 기억 기업 기술 기다 기존 기회 기초 기계 기자 기반 기한 반드 반응
반복 반대 반송 반환 왕복 금융 금액 금지 금방 금요 육지 인물 인쇄 인증 인터 인근 인용 인기 인사 인구 인천
인식 인정 맹세 제목 제한 제공 제거 제외 제재 제출 제품 제작 제일 제대 제휴 모든 모두 모습 모르 모름 모바
모델 모집 모양 모음 모아 모자 모친 국가 국내 국제 국민 국외 국적 국번 국기 국토 어디 어떤 어제 어느 어떻
어린 어머 어려 어른 어두 은행 은행의 은밀 편지 편의 편집 편리 용도 용의 용량 용어 용지 한국 한글 한번 한다
한계 한쪽 한편 한테 한자 한눈 한때 한꺼 김치 김밥 박스 박물 최근 최대 최소 최초 최종 최신 최고 최선 강조
강의 강력 강한 강제 강원 윤리 장소 장기 장치 장면 장비 장애 장난 장관 임시 임의 임의로 황금 송금 송신 홍보
양식 양쪽 양의 심각 심사 심한 심리 곽티 여기 여러 여권 여행 여성 여부 여전 여자 여유 염려 사랑 보라 미소
하늘 바다 사실 수사 수정 수신 시간 시작 시장 가을 보람 다솜
""".split())
_TITLES = frozenset("""
mr mrs ms miss dr prof sir madam jr sr phd md esq 씨 님 군 양 대표 이사 부장 차장 과장 팀장 사장 회장
교수 기자 의원 박사 선생 선생님 본인 가명 실종자 피해자 용의자 의뢰인 보호자 목격자 신고자 담당자 작성자
고객 대표이사 형사 경위 경감 경사 변호사 의사 남 여 남성 여성
""".split())
_SURNAMES = frozenset("김이박최정강조윤장임한오서신권황안송전홍유고문양손배백허남심노하곽성차주우구민류"
                      "나진지엄채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제모탁국어은편용")
_SURNAMES_2 = ("남궁", "황보", "제갈", "선우", "독고", "사공", "서문", "동방")
_TITLE_KO = (r"(?:씨|님|군|양|옹|선생님|선생|대표이사|대표|이사장|이사|부장|차장|과장|팀장|실장|국장"
             r"|본부장|사장|회장|교수|기자|의원"
             r"|박사|변호사|의사|형사|경위|경감|경사|경장|순경|대리|주임|사원|소장|원장|목사|신부|스님"
             r"|선수|감독|작가|배우|가수|할머니"
             r"|할아버지|아저씨|아주머니|아줌마|어머니|아버지|엄마|아빠|언니|누나|오빠|동생|아들|딸"
             r"|학생|어린이|여사|시장|판사|검사"
             r"|간호사|본인|가족|측|네|들)")
_PARTICLE = (r"(?:하고|이라고|이라는|이라면|이라도|이라|라고|라는|라면|라도|입니다만|입니다|이었습니다"
             r"|였습니다|이었다|였다|이었|이에요|예요"
             r"|이다|이며|이고|이니|이나|이든지|이든|이란|이랑|이야|이여|이죠|인데|인지|인가|이|에게서"
             r"|에게로|에게|에서|에는|에도|에의|에"
             r"|한테서|한테|께서|께|으로서|으로써|으로부터|으로|로서|로써|로부터|로|은|는|가|을|를|의"
             r"|와|과|랑|도|만|까지|부터|조차|마저"
             r"|처럼|만큼|보다|같이|대로|밖에|뿐|나|란|며|고|죠|요|아|야|다|인|일|외|등|및)")
# What follows a Korean name that stands for a person, up to the end of the word.
_AFTER_NAME = re.compile(rf"{_TITLE_KO}{{0,3}}{_PARTICLE}{{0,4}}(?![가-힣])")
# The same for a name that is a word: "한국인", "이상하고" stay.
_AFTER_COMMON = re.compile(r"(?:은|는|이|가|을|를|의|에|에게|에게서|께서|께|와|과|도|만|로|으로|랑|이랑"
                           r"|아|야|이다|입니다|이며|이고|한테|부터|까지"
                           r"|처럼|보다|이라고|이라는|라는)(?![가-힣])")
_AFTER_TITLE = re.compile(r"\s?(?:씨|님)|\s{0,2}" + _TITLE_KO + rf"{{1,3}}{_PARTICLE}{{0,4}}(?![가-힣])")
# What stands right before a name without a space: "실종자이산".
_BEFORE_NAME = re.compile(r"(?:실종자|실종인|실종아동|피해자|피의자|용의자|의뢰인|보호자|목격자|신고자"
                          r"|담당자|작성자|대상자|당사자|제보자|참고인"
                          r"|고소인|피고인|증인|고인|고객|본인|이름|성명|본명|실명|대표|팀장|부장|과장"
                          r"|사장|회장|교수|기자|의원|박사|형사"
                          r"|학생|아동|선생님|친구|남편|아내|부인|아버지|어머니|아들|동생)$")

# --------------------------------------------------------------------------- folding
_TAGS = r"</?(?:b|i|u|em|strong|span|font|a|p|br|div|td|tr|mark|small|code|wbr|li)\s?/?>"
_UNIT = re.compile(r"(?P<pct>(?:%(?:25)*[0-9A-Fa-f]{2})+)"
                   # quoted-printable: only what is hardly anything else
                   r"|(?P<qp>(?:=[89A-Fa-f][0-9A-Fa-f]){2,}|(?:=[0-9A-F]{2}){4,}"
                   r"|(?<=\w)=40(?=[\w\-]{1,63}\.[a-zA-Z]))"
                   r"|(?P<hex>(?<!\\)(?:\\{1,64}x[0-9a-fA-F]{2}){2,})"
                   r"|(?P<ent>&(?:amp;)*(?:\#[0-9]{1,10};?|\#[xX][0-9a-fA-F]{1,8};?|[a-zA-Z]{2,12};))"
                   r"|(?P<esc>(?:%|(?<!\\)\\{1,64})u[0-9a-fA-F]{4}|(?<!\\)\\{1,64}(?:x[0-9a-fA-F]{2}"
                   r"|[nrt](?![a-z])))"
                   rf"|(?P<none>(?<!\\)\\{1,64}(?=[.@_+\-])|=\r?\n|(?i:{_TAGS}))"
                   r"|(?P<puny>(?<![a-zA-Z0-9\-])[xX][nN]--[a-zA-Z0-9\-]{1,59})", re.ASCII)
_BYTE = re.compile(r"(?:%(?:25)*|=|\\+x)([0-9A-Fa-f]{2})", re.ASCII)
_JAMO = re.compile("[\u1100-\u1112][\u1161-\u1175][\u11a8-\u11c2]?")
# Letters of Hangul one by one, as they are typed ("ㄱㅣㅁ") or in half width.
_INITIAL, _VOWEL = "ㄱㄲㄴㄷㄸㄹㅁㅂㅃㅅㅆㅇㅈㅉㅊㅋㅌㅍㅎ", "ㅏㅐㅑㅒㅓㅔㅕㅖㅗㅘㅙㅚㅛㅜㅝㅞㅟㅠㅡㅢㅣ"
_FINAL = " ㄱㄲㄳㄴㄵㄶㄷㄹㄺㄻㄼㄽㄾㄿㅀㅁㅂㅄㅅㅆㅇㅈㅊㅋㅌㅍㅎ"
_HALF = {0xFFA1 + i: 0x3131 + i for i in range(30)} | {
    a + i: b + i for a, b, n in ((0xFFC2, 0x314F, 6), (0xFFCA, 0x3155, 6), (0xFFD2, 0x315B, 6),
                                 (0xFFDA, 0x3161, 3)) for i in range(n)}
_LETTERS = re.compile("([ㄱ-ㅎ])([ㅏ-ㅣ])([ㄱ-ㅎ](?![ㅏ-ㅣ]))?")
_MARKS = re.compile("[\u0300-\u036f]")
# Outside these a character may have another form that means the same.
_ODD = re.compile("[^\t\n\r -~가-힣\u4e00-\u9fff\u3041-\u3096\u30a1-\u30fa·…–—“”‘’•「」『』、。]")
_SPACE_ESC = {"n": "\n", "r": "\r", "t": "\t"}
# Characters that look like a Latin letter or show nothing. Known values go through the same table, so a name
# that is really written in Cyrillic is still found.
_LOOKS = {ord(a): b for a, b in zip(
    "аеорсухіјѕһԁԛԝɡвнкмтοανρτυικχıłøđᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘʀꜱᴛᴜᴠᴡʏᴢㆍ",
    "aeopcyxijshdqwgbhkmtoavptuikxilodabcdefghijklmnoprstuvwyz·", strict=True)}
_BLANK = frozenset("\u00ad\u115f\u1160\u3164\uffa0\u2800\u17b4\u17b5")

Spans = tuple[list[int], list[int]]         # where each folded character begins and ends in the original
Hit = tuple[int, int, str, str]             # begin, end, kind, subject


def _bytes_to_text(raw: bytes) -> str:
    for enc in ("utf-8", "cp949"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            pass
    return raw.decode("latin-1")


_MAY_HOLD = re.compile(r"[%&\\=<]|[nN]--")


def _unescape(text: str) -> tuple[str, Spans | None]:
    if not _MAY_HOLD.search(text) or not _UNIT.search(text):
        return text, None
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    last = 0

    def put(chars: str, a: int, b: int) -> None:
        out.append(chars)
        starts.extend([a] * len(chars))
        ends.extend([b] * len(chars))

    def plain(a: int, b: int) -> None:
        out.append(text[a:b])
        starts.extend(range(a, b))
        ends.extend(range(a + 1, b + 1))

    for m in _UNIT.finditer(text):
        plain(last, m.start())
        last = m.end()
        if m["none"]:
            pass
        elif m["puny"]:
            try:
                put(m[0][4:].encode().decode("punycode"), *m.span())
            except (UnicodeError, ValueError, OverflowError):
                plain(*m.span())
        elif m["pct"] or m["qp"] or m["hex"]:
            parts = list(_BYTE.finditer(text, m.start(), m.end()))
            raw = bytes(int(p[1], 16) for p in parts)
            chars = _bytes_to_text(raw)
            enc = next((e for e in ("utf-8", "cp949") if _encodes(chars, e, raw)), "latin-1")
            i = 0
            for c in chars:
                n = len(c.encode(enc))
                put(c, parts[i].start(), parts[i + n - 1].end())
                i += n
        elif m["ent"]:
            named = "&" + m[0].rpartition("&")[2].replace("amp;", "")
            put(html.unescape(named) if named != "&" else "&", *m.span())
        else:
            esc = m[0].lstrip("\\%")
            put(_SPACE_ESC.get(esc) or chr(int(esc[1:], 16)), *m.span())
    plain(last, len(text))
    return "".join(out), (starts, ends)


def _encodes(chars: str, enc: str, raw: bytes) -> bool:
    try:
        return chars.encode(enc) == raw
    except UnicodeEncodeError:
        return False


def _fold_char(c: str) -> str:
    """The plain form of one character; "" for a mark or an invisible one."""
    if ord(c) in INVISIBLE or c in _BLANK or unicodedata.category(c) in ("Mn", "Me", "Cf"):
        return ""
    if c.isdecimal():
        return str(unicodedata.decimal(c))
    if "가" <= c <= "힣":
        return c
    if 0x1F150 <= (n := ord(c)) <= 0x1F169 or 0x1F170 <= n <= 0x1F189:         # white letters on black
        return chr((n - 0x1F150) % 32 + 97)
    if c == "\u3161":                   # alone: used as a dash
        return "-"
    if c == "…":                        # not three dots: it says that a text was cut here
        return c
    return unicodedata.normalize("NFKC", _MARKS.sub("", unicodedata.normalize("NFKD", c))).casefold(
        ).translate(_LOOKS)


def _syllable(m: re.Match[str]) -> str:
    try:
        return chr(0xAC00 + (_INITIAL.index(m[1]) * 21 + _VOWEL.index(m[2])) * 28 + _FINAL.index(m[3] or " "))
    except ValueError:                  # a letter that cannot stand there
        return m[0]


_HALF_WIDTH = re.compile("[\uffa1-\uffdc]")


def fold(text: str) -> tuple[str, Spans | None]:
    """(folded text, map to the original); None for the map when every character is still in its place."""
    s, spans = _unescape(text)
    for _ in range(3 if spans else 0):          # one way of writing inside another: "%26%2364%3B"
        s, inner = _unescape(s)
        if inner is None or spans is None:
            break
        first, last = spans
        spans = [first[i] for i in inner[0]], [last[i - 1] for i in inner[1]]
    if not _ODD.search(s):
        return s.lower().replace("。", "."), spans
    if _HALF_WIDTH.search(s):
        s = s.translate(_HALF)
    known: dict[str, str] = {}
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        j = i + 1
        if "\u1100" <= c <= "\u1112" and (m := _JAMO.match(s, i)):      # a Mac writes file names like that
            f, j = unicodedata.normalize("NFC", m[0]), m.end()
        elif "\u3131" <= c <= "\u314e" and (m := _LETTERS.match(s, i)):
            f, j = _syllable(m), m.end()
        elif (f := known.get(c)) is None:                               # type: ignore[assignment]
            f = known[c] = "." if c == "。" else _fold_char(c)
        a, b = (i, j) if spans is None else (spans[0][i], spans[1][j - 1])
        if f:
            out.append(f)
            starts.extend([a] * len(f))
            ends.extend([b] * len(f))
        elif ends:
            ends[-1] = b                # an accent goes with its letter
        i = j
    return "".join(out), (starts, ends)


_NO_MARKS = {i: None for i in range(128) if not chr(i).isalnum()}
_NOT_ALNUM = re.compile(r"[\W_]+")


def _compact(folded: str) -> str:
    return _NOT_ALNUM.sub("", folded)


def _script(c: str) -> str:
    """hangul | han (Chinese and Japanese, written without spaces) | digit | letter | ""."""
    if "가" <= c <= "힣":
        return "hangul"
    if "\u3040" <= c <= "\u30ff" or "\u3400" <= c <= "\u9fff":
        return "han"
    return "digit" if c.isdecimal() else "letter" if c.isalnum() else ""


# --------------------------------------------------------------------------- what is known
@dataclass(slots=True)
class _Value:
    """One way of writing a known value, as its letters and digits."""
    kind: str                   # phone | email | name | hash | lead: one word of a name
    subject: str                # the same for all the ways of writing one subject
    whole: str                  # all letters and digits
    breaks: frozenset[int] = frozenset()        # name: where something may stand between them
    exact: str = ""             # username: the folded value itself, punctuation included
    apart: bool = False         # Korean name, the given name first
    common: bool = False        # also an ordinary word
    person: bool = False
    joined: bool = False        # clear enough to be hidden inside a longer word
    calling: str = ""           # phone: calling code


@dataclass(slots=True)
class _Index:
    """Finds the known values in the letters and digits of a text."""
    keys: dict[int, dict[str, set[int]]] = field(default_factory=dict)      # key length -> key -> lengths
    lengths: dict[str, tuple[int, ...]] = field(default_factory=dict)       # the same, the longest first
    values: dict[str, list[_Value]] = field(default_factory=dict)
    ordered: tuple[list[str], list[str]] = field(default_factory=lambda: ([], []))   # forwards, backwards
    whole: dict[str, list[_Value]] = field(default_factory=dict)            # the same without a limit

    def add(self, v: _Value) -> None:
        if not v.whole:
            return
        part = v.whole[:_LONGEST]
        k = min(_KEY, len(part))
        self.keys.setdefault(k, {}).setdefault(part[:k], set()).add(len(part))
        self.values.setdefault(part, []).append(v)
        if len(v.whole) > _LONGEST:
            self.values[part].sort(key=lambda x: -len(x.whole))

    def places(self, text: str) -> list[int]:
        out: list[int] = []
        for k, table in self.keys.items():
            out += [i for i in range(len(text) - k + 1) if text[i:i + k] in table]
        return sorted(set(out))

    def at(self, text: str, i: int) -> Iterable[tuple[int, _Value]]:
        """(end, value) of everything that fits at ``i``, the longest first."""
        near = text[i:i + _KEY]
        lengths = self.lengths.get(near)
        if lengths is None:
            lengths = tuple(sorted({n for k, table in self.keys.items() for n in table.get(near[:k], ())
                                    if len(near) >= k}, reverse=True))
            if len(self.lengths) >= _CACHED:
                self.lengths.clear()
            self.lengths[near] = lengths
        left = len(text) - i
        for n in lengths:
            if n <= left:
                for v in self.values.get(text[i:i + n], ()):
                    if n < _LONGEST or text.startswith(v.whole, i):
                        yield i + len(v.whole), v

    def rest_of(self, part: str, *, end: bool) -> _Value | None:
        """A value that begins with ``part``, or with ``end`` one that ends with it. A few characters of a
        checksum are nothing."""
        if not self.whole:
            for vs in self.values.values():
                for v in vs:
                    self.whole.setdefault(v.whole, []).append(v)
            self.ordered = sorted(self.whole), sorted(w[::-1] for w in self.whole)
        words, part = self.ordered[end], part[::-1] if end else part
        for i in range(bisect_left(words, part), len(words)):
            if not words[i].startswith(part):
                break
            for v in self.whole[words[i][::-1] if end else words[i]]:
                if v.kind != "hash" or len(part) >= _HASH_PART:
                    return v
        return None


def _calling_codes() -> frozenset[str]:
    from ..modules.person.phone import CALLING_CODES  # late: loads the modules
    return frozenset(CALLING_CODES)


_CUT_AT = frozenset({200, 300, 500, 1000, 2000, 4000, 4096})        # lengths our own code cuts texts to
_HASH_PART = 8                  # characters of a checksum that say which one it is
_GAP = 3                        # characters between the parts of a name or an address
_PHONE_GAP = 5
_HEX_RUN = re.compile(r"[0-9a-f]{32,}")
_SPACED = re.compile(r"[^\w]{0,3}[@＠]+[^\w]{0,3}|\W{0,3}[\[({<]\W{0,2}[\])}>]?\W{0,3}"
                     r"|\s{1,3}|\W{0,2}[|,;:=]\W{0,2}")
_SEP = rf"[\s()./·•∙⋅{_DASH}]"
_ANY = rf"[\s()./,_~·•∙⋅{_DASH}]"      # in a number that begins as clearly as 010
_ITEM = re.compile(r"(?:\b(?:user\s?name|user|login|handle|account|nick\s?name|nick|person)(?::\w+)?"
                   r"|(?:아이디|사용자명|사용자|계정|닉네임|별명)(?:은|는|이|가)?"
                   r"|텔레그램|텔레|인스타(?:그램)?|카카오톡?|카톡|페이스북|페북|트위터|틱톡|디스코드|스레드)"
                   r"\s{0,2}[:=]?\s{0,2}[\"'@]?$"
                   # in English only with a mark: "Instagram news" is news
                   r"|\b(?:telegram|instagram|insta|twitter|facebook|tiktok|discord|snapchat|kakao(?:talk)?|threads"
                   r"|github|reddit|line|signal|skype|wechat|vk)(?:\s?id)?\s{0,2}[:=]\s{0,2}[\"'@]?$")
# "https://…/", and without a scheme the sites where an account follows: "t.me/s/". "example.com/news" stays.
_PATH = re.compile(r"(?://[^/\s]{1,200}|(?<![\w@/\-])(?:t\.me|telegram\.me|vk\.com|velog\.io|keybase\.io"
                   r"|linktr\.ee|bsky\.app|twitch\.tv|behance\.net|threads\.(?:net|com)|blog\.naver\.com"
                   r"|(?:x|twitter|instagram|facebook|fb|tiktok|github|gitlab|reddit|youtube|linkedin|medium"
                   r"|pinterest|snapchat|soundcloud|steamcommunity|flickr)\.com))/"
                   r"(?:@|s/|u/|c/|user/|users/|in/|profile/|id/|people/|member/|members/)?$")
# Sites that give every account a host of its own: "mark.tumblr.com"
_OWN_HOST = re.compile(r"\.(?:tumblr|blogspot|wordpress|livejournal|deviantart|bandcamp|tistory|substack"
                       r"|medium|neocities|github|gitlab|itch|carrd|artstation)\.[a-z]{2,3}(?![a-z0-9\-])")
# "mark님", "mark에게", "mark#1234": a person, whatever else the word means
_SOMEONE = re.compile(r"\s?(?:씨|님)|에게|한테|께|#[0-9]{4}(?![0-9])")

# An e-mail address nobody has added as an item. In an address (percent signs are read by then) "=" and "/"
# stand in front of it, so they are not taken as a part.
_AT = re.compile(r"\s{1,2}@\s{1,2}|@|\s?[\[({<]\s?(?:at|@|골뱅이)\s?[\])}>]\s?")
_LOCAL = re.compile(r"(?:\"[^\"\n]{1,64}\"|[\w.+\-!#$*^~'%]{1,64})\Z")
_HOST = re.compile(r"(?:[\w\-]{1,63}(?:\.|\s?[\[({<]\s?(?:dot|\.|점)\s?[\])}>]\s?)){1,8}"
                   r"(?:[a-z][a-z0-9\-]{1,62}|[^\W\d_a-z][^\W_a-z]{1,62}|[^\W\d_][^\W\d_가-힣]{1,62})"
                   r"|\[(?:[0-9]{1,3}\.){3}[0-9]{1,3}\]")
_MAY_AT = re.compile(r"[@\[({<]")
_BRACKETS = re.compile(r"\s?[\[({<]\s?(\w+|\.)\s?[\])}>]\s?")
_ELLIPSIS = re.compile("…")
_EMAIL_CUT = re.compile(r"[\w.+\-]{1,64}@[\w.\-]*…")
_EMAIL_END = re.compile(r"[\w.+\-]{1,64}@[\w.\-]*$")
# Phone numbers nobody has added: only forms that are hardly anything else.
_EDGE_L, _EDGE_R = r"(?<![0-9a-z])(?<![0-9][.,\-])", r"(?![0-9a-z])"
_PHONES = tuple(re.compile(p) for p in (
    rf"(?<![0-9a-z])\+(?![0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}t)[1-9](?:{_SEP}{{0,3}}[0-9]){{6,14}}(?![0-9])",
    rf"{_EDGE_L}(?:82{_SEP}{{0,2}})?\(?0(?:2|[3-6][1-5]|70|50[0-9]?|80"
    rf"|1[016789])\)?{_SEP}{{1,3}}[0-9]{{3,4}}{_SEP}{{1,3}}[0-9]{{4}}"
    + _EDGE_R,
    rf"{_EDGE_L}01[016789]{_ANY}{{0,3}}[0-9]{{3,4}}{_ANY}{{0,3}}[0-9]{{4}}{_EDGE_R}",
    rf"{_EDGE_L}(?:0(?:2|[3-6][1-5]|70|50[0-9]|80)[0-9]{{7,8}}"
    rf"|0?0?82{_SEP}{{0,2}}0?1[016789]{_SEP}{{0,2}}[0-9]{{3,4}}{_SEP}{{0,2}}[0-9]{{4}}){_EDGE_R}",
    rf"{_EDGE_L}(?:1{_SEP})?(?:\([2-9][0-9]{{2}}\)\s?[0-9]{{3}}[.\- ]"
    rf"|[2-9][0-9]{{2}}([.\-])[0-9]{{3}}\1)[0-9]{{4}}{_EDGE_R}",
    r"(?<=wa\.me/)\+?[0-9]{7,15}|(?<=phone=)\+?[0-9]{7,15}"
    r"|(?:(?<=tel:)|(?<=sms:)|(?<=callto:))\+?[0-9][0-9().\-]{5,23}[0-9]"))
# What is left of one when the text was cut in the middle of it: "010-1234-…", "…10-1234-5678"
_PHONE_CUT = tuple(re.compile(p) for p in (
    rf"(?<![0-9a-z])(?<![0-9][.,\-])((?:\+[1-9]|\(?0[0-9])(?:{_SEP}{{0,3}}[0-9]){{3,14}}){_SEP}{{0,3}}…",
    rf"(?<![0-9a-z])…{_SEP}{{0,3}}([0-9](?:{_SEP}{{0,3}}[0-9]){{0,10}}{_SEP}{{0,3}}[0-9]{{4}}){_EDGE_R}(?!-[0-9])"))
_SOME_DIGITS = re.compile(r"[0-9](?:[^0-9]{0,5}[0-9]){6}")
_ABROAD = re.compile(rf"{_EDGE_L}00([1-9])(?:{_SEP}{{0,2}}[0-9]){{8,13}}{_EDGE_R}")
_NOUGHT = "공영빵0"
_SPOKEN = re.compile(rf"(?<![0-9a-z])[{_NOUGHT}]\W{{0,2}}[일1]\W{{0,2}}[공영빵0일1육륙6칠7팔8구9]"
                     rf"(?:\W{{0,3}}[{_NOUGHT}일이삼사오육륙칠팔구1-9]){{7,8}}(?![0-9])")
_SAID = str.maketrans("공영빵일이삼사오육륙칠팔구", "0001234566789")
_PHONE_WORD = re.compile(r"(?:\b(?:tel|telephone|phone|mobile|cell|fax|whatsapp|hp|h\.p)"
                         r"|전화|휴대폰|휴대전화|핸드폰|연락처|팩스|직통|폰|☎|📞|📱)"
                         r"(?:\s?(?:no|number|번호))?(?:는|은|이"
                         r"|가)?\W{0,5}(\(?[0-9](?:[\s()./\-]{0,3}[0-9]){6,14})(?![0-9])")
_PHONE_FIELD = re.compile(r"\b(?:tel|telephone|(?:cell|mobile|smart)?phones?|mobile|cell|fax|whatsapp"
                          r"|hp|msisdn)\b"
                          r"|전화|휴대폰|핸드폰|연락처|팩스", re.IGNORECASE)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|[_\-.]+")
_BARE_PHONE = re.compile(rf"\s*\+?\(?[0-9](?:{_SEP}{{0,3}}[0-9]){{6,14}}\s*")
_DECIMAL = re.compile(r"\+?[0-9]{1,3}\.[0-9]{3,}")
_DATE = re.compile(r"(?:19|20)[0-9]{2}[./\-\s]")



# Text packed into letters and digits: capitals are in it, or small letters and digits without a dash.
_PACKED = re.compile(r"(?<![A-Za-z0-9+/_\-%])(?=[a-z0-9+/_\-]*[A-Z%]|[a-z+/_]*[0-9][a-z0-9]*(?![a-z0-9\-]))"
                     r"(?![A-Z]{2,5}-[0-9]+-|[0-9]{4}-[0-9]{2}-[0-9]{2})(?:[A-Za-z0-9+/_\-]"
                     r"|%2[BbFf]){8,}(?:=|%3[Dd]){0,2}", re.ASCII)
_PLAIN_WORD = re.compile(r"[a-z\-_/]+|[A-Z\-_/]+|[0-9\-_/]+|[A-Z]?[a-z]+|[0-9a-f]{40}|[0-9a-f]{64}")
_HEX_WORD = re.compile(r"[0-9a-fA-F]+")
_NAME_KEY = re.compile(r"\b(?:(?:first|last|given|family|middle|sur|fore) ?name|surname|forename)\b"
                       r"|^(?:성|이름)$", re.IGNORECASE)
_CALLED = re.compile(r"(?:^|[^\w])(?:mr|mrs|ms|miss|dr|prof|professor|sir|madam|officer"
                     r"|detective)\.?\s{0,2}$")
_NEXT_WORD = re.compile(r"[\W_]{1,10}([^\W\d_가-힣]{1,30})")


def _unpacked(token: str) -> Iterator[str]:
    """The readable text that a word in Base64 or in hexadecimal digits stands for."""
    if _PLAIN_WORD.fullmatch(token):
        return
    token = unquote(token) if "%" in token else token
    packed = token.rstrip("=")
    if len(packed) % 2 == 0 and _HEX_WORD.fullmatch(packed):
        try:
            text = bytes.fromhex(packed).decode()
            if text.isprintable():
                yield text
        except ValueError:
            pass
    parts = [packed]
    for mark in "/_-":                  # it may be a part of a path or of a file name as well
        if mark in packed:
            parts += [p for p in packed.split(mark) if len(p) >= 8 and not _PLAIN_WORD.fullmatch(p)]
    for part in parts:
        part = part.replace("-", "+").replace("_", "/")[:200_000]
        if len(part) % 4 == 1:
            part = part[:-1]
        try:
            raw = base64.b64decode(part + "=" * (-len(part) % 4))
        except (binascii.Error, ValueError):
            continue
        text = raw.decode("utf-8", "ignore")
        if 10 * sum(c.isprintable() or c.isspace() for c in text) >= 7 * max(len(text), len(raw) // 3):
            yield text


class Redactor:
    """``known``: (type, value) of the items of the case, in the order in which they get their numbers."""

    def __init__(self, known: Iterable[tuple[str, str]], mask: Iterable[str], lang: str = "en",
                 seconds: float = SECONDS) -> None:
        self._until = time.monotonic() + seconds
        self.mask = frozenset(mask)
        self._ko = lang == "ko"
        self._codes = _calling_codes() if "phones" in self.mask else frozenset()
        self._numbers: dict[tuple[str, str], str] = {}
        self._counts = {k: count(1) for k in LABELS}
        self._index = _Index()
        self._exact: dict[str, tuple[str, str]] = {}        # folded value -> (kind, subject)
        self._cache: dict[str, str] = {}
        self._leads: dict[str, dict[str, str]] = {}         # first word of a name -> last -> subject
        self._pairs: dict[str, dict[str, tuple[str, str]]] = {}     # a value in two fields -> (kind, subject)
        self._halves: set[str] = set()                      # both sides of the pairs
        self._words: dict[str, str] = {}                    # word of a name -> subject
        self._keys: dict[str, str] = {}
        for type_, value in known:
            self._tick()
            if _KIND_OF.get(type_) in self.mask:
                self._learn(type_, value)

    def _tick(self) -> None:
        if time.monotonic() > self._until:
            raise MaskTimeout("hiding names, numbers and addresses took too long, so no file was written; "
                              "leave out the appendix, or hide fewer kinds of data")

    # ----------------------------------------------------------------- known values
    def _learn(self, type_: str, value: str) -> None:
        folded = fold(value)[0].strip()
        whole = _compact(folded)
        kind = {"phone": "phone", "email": "email"}.get(type_, "name")
        if type_ == "account":
            handles = _handles(value, self._exact)
            for handle in handles:
                self._learn("username", handle)
            if "://" not in value and any(_is_common(h := fold(x)[0], h) for x in handles):
                # "github:mark": the whole of it is clear, "mark" is not
                subject = _compact(fold(handles[0])[0]) or folded
                self._exact[folded] = ("name", subject)
                self._index.add(_Value("name", subject, whole, exact=folded))
            return
        if len(value) > 200:                # its id holds the hash instead of the value
            self._hash(kind, whole, value, ("sha256",))
        if type_ == "phone":
            digits = "".join(c for c in folded if c.isdecimal())
            national, code = self._national(digits, folded.startswith("+"))
            self._exact[folded] = ("phone", national)
            self._index.add(_Value("phone", national, national, calling=code))
        elif type_ == "email":
            self._exact[folded] = ("email", folded)
            local, _, host = folded.partition("@")
            a, h = _compact(local), _compact(host)
            at = len(a)
            dotted = _compact(host.replace(".", " dot "))
            for w, brk in ((a + h, at), (a + "at" + h, at), (a + "at" + dotted, at), (a + "a" + h, at),
                           (a + "골뱅이" + h, at), (a + "골뱅이" + _compact(host.replace(".", "점")), at)):
                self._index.add(_Value("email", folded, w, frozenset({brk})))
            self._pairs.setdefault(a, {})[h] = ("email", folded)
            self._halves |= {a, h}
            for v in dict.fromkeys((value.strip(), value.strip().lower())):
                self._hash("email", folded, v, ("md5", "sha1", "sha256"))
        else:
            self._exact[folded] = ("name", whole or folded)
            if type_ == "username":
                self._index.add(_Value(
                    "name", whole, whole, exact=folded.strip("@"), common=_is_common(folded, folded),
                    joined=len(whole) >= 6 and not folded.isalpha() and not whole.isdecimal()))
            else:
                for tokens, values in _person(folded, whole):
                    for v in values:
                        self._index.add(v)
                    self._learn_words(tokens, whole)

    def _learn_words(self, tokens: list[str], subject: str) -> None:
        """A name in two fields, or with something between its first and its last word."""
        hangul = _script(tokens[0][0]) == "hangul"
        if len(tokens) == 1:
            if not (hangul and 2 <= len(tokens[0]) <= 4):
                return
            name = tokens[0]
            halves = [(name[:n], name[n:]) for n in ((1, 2) if len(name) == 4 else (1,))]
        else:
            halves = [(tokens[0], "".join(tokens[1:])), ("".join(tokens[:-1]), tokens[-1]),
                      (tokens[0], tokens[-1])]
        for x, y in halves:
            self._pairs.setdefault(x, {})[y] = ("name", subject)
            self._halves |= {x, y}
            for word in (x, y):
                self._words.setdefault(word, subject)
        first, last = tokens[0], tokens[-1]
        if len(tokens) == 1 or hangul or len(last) < 2 or _script(first[0]) != "letter":
            return
        for x, y in ((first, last), (last, first)):
            if x not in self._leads:
                self._index.add(_Value("lead", "", x))
            self._leads.setdefault(x, {})[y] = subject

    def _hash(self, kind: str, subject: str, value: str, names: tuple[str, ...]) -> None:
        """A gravatar address holds the hash of an e-mail address: whoever guesses it can check the guess."""
        for name in names:
            digest = hashlib.new(name, value.encode(), usedforsecurity=False).hexdigest()
            self._index.add(_Value("hash", f"{kind}\0{subject}", digest))

    def _national(self, digits: str, international: bool) -> tuple[str, str]:
        """(number without calling code and leading zeros, calling code)"""
        code = ""
        if international or digits.startswith("00"):
            digits = digits.lstrip("0")
            code = next((digits[:n] for n in (3, 2, 1) if digits[:n] in self._codes), "")
            digits = digits[len(code):]
        elif digits.startswith("82") and len(digits) >= 11:         # "821012345678" in a messenger link
            code, digits = "82", digits[2:]
        return digits.lstrip("0") or digits, code

    def _name(self, kind: str, subject: str) -> str:
        if kind == "hash":
            kind, _, subject = subject.partition("\0")
        key = (kind, subject)
        if key not in self._numbers:
            self._numbers[key] = f"[{LABELS[kind][self._ko]} {next(self._counts[kind])}]"
        return self._numbers[key]

    # ----------------------------------------------------------------- a text
    def text(self, text: str, *, phone: bool = False) -> str:
        """``text`` with everything hidden. ``phone``: it stands in a field for a phone number."""
        if not text or not self.mask:
            return text
        if not phone and (known := self._cache.get(text)) is not None:
            return known
        self._tick()
        plain = text
        text = _PACKED.sub(self._packed, text)
        folded, spans = fold(text)
        found = self._known(folded, text, spans) + self._clear_forms(folded, phone)
        out = self._replace(text, folded, found, spans) if found else text
        text = plain
        if not phone and len(text) <= 300:
            if len(self._cache) >= _CACHED:
                self._cache.clear()
            self._cache[text] = out
        return out

    def _packed(self, m: re.Match[str]) -> str:
        cut = m.string[:m.start()].strip() == "…", m.string[m.end():].strip() == "…"
        texts = _unpacked(m[0]) if not cut[0] else (x for n in range(4) for x in _unpacked(m[0][n:]))
        for text in texts:
            text = "…" * cut[0] + text + "…" * cut[1]
            folded, spans = fold(text)
            if found := self._known(folded, text, spans) + self._clear_forms(folded, False):
                return self._name(*min(found)[2:])
        return m[0]

    def _replace(self, text: str, folded: str, found: list[Hit], spans: Spans | None) -> str:
        found.sort(key=lambda f: (f[0], -f[1]))
        chosen: list[Hit] = []
        rest: list[Hit] = []
        for f in found:
            (rest if chosen and f[0] < chosen[-1][1] else chosen).append(f)
        # "Doe Smith" in "John Doe Smith": what the first hit has left over goes, too. In "John Doe, John Doe"
        # nothing is left over of "Doe, John".
        covered = {i for a, b, *_ in chosen for i in range(a, b)} if rest else set()
        chosen += [f for f in rest if any(i not in covered and folded[i].isalnum()
                                          for i in range(f[0], f[1]))]
        merged: list[Hit] = []
        for f in sorted(chosen, key=lambda f: (f[0], -f[1])):
            if merged and f[0] < merged[-1][1]:
                a, b, kind, subject = merged[-1]
                if f[1] - f[0] > b - a:         # named after the longer one
                    kind, subject = f[2:]
                merged[-1] = (a, max(b, f[1]), kind, subject)
            else:
                merged.append(f)
        out, last = [], 0
        for a, b, kind, subject in merged:
            begin, end = (a, b) if spans is None else (spans[0][a], spans[1][b - 1])
            begin = max(begin, last)
            out += [text[last:begin], self._name(kind, subject)]
            last = max(end, last)
        return "".join(out) + text[last:]

    def _known(self, folded: str, text: str, spans: Spans | None) -> list[Hit]:
        """(begin, end, kind, subject) of the known values in a folded text."""
        if (whole := self._exact.get(folded.strip())) and folded.strip():
            return [(0, len(folded), *whole)]
        small = _compact(folded)
        if small and len(small) <= _LONGEST and (whole := self._exact.get(small)) and whole[0] == "name":
            return [(0, len(folded), *whole)]
        found: list[Hit] = []
        places = self._index.places(small)
        where = [i for i, c in enumerate(folded) if c.isalnum()] if places else []
        skip = 0
        for n, i in enumerate(places):
            if not n % 512:
                self._tick()
            if i < skip:
                continue
            tries = 0
            for end, v in self._index.at(small, i):
                if v.kind == "lead":
                    if hit := self._led(v.whole, folded, where[i], where[end - 1] + 1, text, spans):
                        found.append(hit)
                    continue
                if hit := self._fits(v, folded, where[i:end], text, spans):
                    found.append((*hit, v.kind, v.subject))
                    break
                tries += 1
                if tries >= _TRIES:         # nobody can tell which one it is: hide it
                    longest = next(e for e, x in self._index.at(small, i) if x.kind != "lead")
                    found.append((where[i], where[longest - 1] + 1, v.kind, v.subject))
                    skip = longest
                    break
        if small and len(text) in _CUT_AT:
            found += self._cut_off(folded, text, spans, len(folded))
        for m in _ELLIPSIS.finditer(folded) if small else ():
            found += self._cut_off(folded, text, spans, m.start())
            if not folded[:m.start()].strip() or not folded[m.start() - 1].isalnum():
                found += self._cut_off(folded, text, spans, m.end(), front=True)
        return found

    def _cut_off(self, folded: str, text: str, spans: Spans | None, cut: int, *,
                 front: bool = False) -> list[Hit]:
        """A value of which only the beginning was left before ``cut``, or with ``front`` only its end behind
        it, because the text begins in the middle of it (``watch._shown``)."""
        lo, hi = (cut, cut + 200) if front else (max(0, cut - 200), cut)
        where = [i for i, c in enumerate(folded[lo:hi], lo) if c.isalnum()]
        where = where[:64] if front else where[-64:]
        for n in range(len(where), 1, -1):
            at = where[:n] if front else where[-n:]
            part, a, b = "".join(folded[i] for i in at), at[0], at[-1] + 1
            one = _script(part[-1 if front else 0])
            if n < 4 and one != "hangul":
                continue
            beside = _script(folded[b:b + 1] if front else folded[a - 1:a])
            if one == "hangul" and beside == one:
                if not (_AFTER_NAME.match(folded, b) if front
                        else _BEFORE_NAME.search(folded[max(0, a - 6):a])):
                    continue
            elif beside and (front or beside == one and one != "digit"):
                continue
            v = self._index.rest_of(part, end=front)
            if v is None:
                continue
            if v.kind != "lead":
                return [(a, b, v.kind, v.subject)]
            if v.whole not in _COMMON or text[a if spans is None else spans[0][a]].isupper():
                return [(a, b, "name", next(iter(self._leads[v.whole].values())))]
        return []

    def _led(self, word: str, folded: str, a: int, b: int, text: str, spans: Spans | None) -> Hit | None:
        """"John M. Doe", "Doe, Mr. John", "J. Doe", "Mr. Doe" from one word of the name."""
        if b - a != len(word) or _script(folded[a - 1:a]) == "letter" or _script(folded[b:b + 1]) == "letter":
            return None
        others = self._leads[word]

        def capital(i: int) -> bool:
            return text[i if spans is None else spans[0][i]].isupper()

        end = b
        for _ in range(3):
            m = _NEXT_WORD.match(folded, end)
            if m is None:
                break
            end = m.end()
            if (subject := others.get(m[1])) and (
                    word not in _COMMON and m[1] not in _COMMON or capital(a) and capital(m.start(1))):
                return a, end, "name", subject
        before = folded[max(0, a - 12):a]
        if _CALLED.search(before) and (word not in _COMMON or capital(a)):
            return a, b, "name", next(iter(others.values()))
        if m := re.search(r"(?<![^\W\d_])([^\W\d_])(\.?)[ \-]{0,2}$", before):
            i = a - len(m[0])
            if (m[2] or capital(i) and capital(a)) and (
                    subject := next((s for y, s in others.items() if y[0] == m[1]), "")):
                return i, b, "name", subject
        if (m := re.match(r",?\s{1,2}([^\W\d_])\.(?!\w)", folded[b:b + 8])) and (
                subject := next((s for y, s in others.items() if y[0] == m[1]), "")):
            return a, b + m.end(), "name", subject
        return None

    def _fits(self, v: _Value, folded: str, at: list[int], text: str,
              spans: Spans | None) -> tuple[int, int] | None:
        a, b = at[0], at[-1] + 1
        gaps = {n: at[n] - at[n - 1] - 1 for n in range(1, len(at)) if at[n] - at[n - 1] > 1} \
            if b - a > len(at) else {}
        before, after = folded[a - 1:a], folded[b:b + 1]
        if v.kind == "hash":
            return None if gaps or before.isalnum() or after.isalnum() else (a, b)
        if v.kind == "email":
            return self._email_fits(v, folded, at, gaps, before, after)
        if any(m.start() < b and m.end() > a for m in _HEX_RUN.finditer(folded, max(0, a - 128), b + 128)):
            return None                     # a checksum, not a number or a name
        if v.kind == "phone":
            return self._phone_fits(v, folded, a, b, gaps)
        if v.exact:
            lead = len(v.exact) - len(v.exact.lstrip("._-"))
            a, b = a - lead, a - lead + len(v.exact)
            if a < 0 or folded[a:b] != v.exact:
                return None
            before, after = folded[a - 1:a], folded[b:b + 1]
        elif gaps and not _gaps_fit(v, gaps, folded, at):
            return None
        if _script(v.whole[0]) == _script(v.whole[-1]) == "hangul" and len(v.whole) > 1:
            return (a, b) if _korean_fits(v, folded, a, b, gaps) else None
        if v.common:
            upper = text[a if spans is None else spans[0][a]].isupper()
            if v.person and upper and not before.isalnum() and not after.isalnum():
                return a, b
            quoted = before in ('"', "'", "“", "‘", "`") and after in ('"', "'", "”", "’", "`") and before
            alone = _script(after) not in ("letter", "digit") and after not in ("-", "_")
            profile = before in ("/", "@") and alone and _PATH.search(folded[max(0, a - 300):a])
            person = not before.isalnum() and (_SOMEONE.match(folded, b) or before not in (".", "-")
                                               and _OWN_HOST.match(folded, b))
            entity = _ITEM.search(folded[max(0, a - 80):a]) and alone and not before.isalnum()
            clear = quoted or profile or person or entity or before == "@" and not after.isalnum()
            return (a, b) if clear else None
        return (a, b) if _stands_alone(v, folded, a, b, before, after, bool(gaps)) else None

    @staticmethod
    def _email_fits(v: _Value, folded: str, at: list[int], gaps: dict[int, int], before: str,
                    after: str) -> tuple[int, int] | None:
        cut, = v.breaks
        if any(g > (_PHONE_GAP if n == cut else _GAP) for n, g in gaps.items()) or before.isalnum() \
                or _script(after) in ("letter", "digit"):
            return None
        between = folded[at[cut - 1] + 1:at[cut]] if 0 < cut < len(at) else "@"
        spelled = len(at) != len(_compact(v.subject))           # "name at host dot com"
        return (at[0], at[-1] + 1) if spelled and between or _SPACED.fullmatch(between) else None

    def _phone_fits(self, v: _Value, folded: str, a: int, b: int,
                    gaps: dict[int, int]) -> tuple[int, int] | None:
        short = len(v.whole) < 7
        if any(g > (0 if short else _PHONE_GAP) for g in gaps.values()) or folded[b:b + 1].isdecimal():
            return None
        run = a
        while run and a - run < 9 and folded[run - 1].isdecimal():
            run -= 1
        lead = folded[run:a].removeprefix("00").removeprefix("011")
        code = lead.removesuffix("0") if lead != "0" else ""
        if code and not {code, lead} & self._codes or run and folded[run - 1].isdecimal():
            return None
        if short and (lead not in ("", "0", v.calling, v.calling + "0") or folded[run - 1:run] in (".", ",",
                                                            "-", "/") or folded[b:b + 1] in (".", ",", "-",
                                                            "/")
                      or _script(folded[run - 1:run]) == "letter"):
            return None
        code = v.calling or r"[1-9][0-9]{0,2}"
        head = re.search(rf"(?:(?:\+|(?<![0-9])(?:00|011)){_SEP}{{0,3}}{code}|(?<![0-9]){v.calling or 'x'}|)"
                         rf"{_SEP}{{0,3}}\(?0?\)?{_SEP}{{0,3}}$", folded[max(0, run - 14):run])
        if head and any(c.isdecimal() for c in head[0]):
            run -= len(head[0].lstrip(" \t\n./-"))
        elif folded[run - 1:run] == "+":
            run -= 1
        return run, b

    def _clear_forms(self, folded: str, phone: bool) -> list[Hit]:
        out: list[Hit] = []
        if "emails" in self.mask and _MAY_AT.search(folded):
            for at in _AT.finditer(folded):
                local = _LOCAL.search(folded, max(0, at.start() - 66), at.start())
                host = _HOST.match(folded, at.end())
                if local and host:
                    a = local.start() + len(local[0]) - len(local[0].lstrip("'*.-~"))
                    out.append((a, host.end(), "email",
                                folded[a:at.start()] + "@" + _BRACKETS.sub(".", host[0])))
            for rx in (_EMAIL_CUT, *([_EMAIL_END] if len(folded) in _CUT_AT else [])):
                out += [(*m.span(), "email", m[0]) for m in rx.finditer(folded)]
        if "phones" in self.mask:
            if "…" in folded:
                out += [(*m.span(1), "phone", self._number(m[1])) for rx in _PHONE_CUT
                        for m in rx.finditer(folded) if sum(c.isdecimal() for c in m[1]) > 4]
            if (phone and len(folded.strip()) <= 100 and _BARE_PHONE.fullmatch(folded)
                    and not _DATE.match(folded)):
                out.append((0, len(folded), "phone", self._number(folded)))
            if not folded.isascii():
                out += [(*m.span(), "phone", self._number(m[0].translate(_SAID)))
                        for m in _SPOKEN.finditer(folded) if not m[0].isascii()]
            if not _SOME_DIGITS.search(folded):
                return out
            for m in _ABROAD.finditer(folded):
                national, code = self._national("".join(c for c in m[0] if c.isdecimal()), True)
                if code and len(national) >= 7:
                    out.append((*m.span(), "phone", national))
            for rx in (*_PHONES, _PHONE_WORD):
                for m in rx.finditer(folded):
                    a, b = m.span(1) if rx is _PHONE_WORD else m.span()
                    dated = rx is _PHONE_WORD and _DATE.match(folded, a)
                    if not dated and not _DECIMAL.fullmatch(folded, a, b):
                        out.append((a, b, "phone", self._number(folded[a:b])))
        return out

    def _number(self, shown: str) -> str:
        digits = "".join(c for c in shown if c.isdecimal())
        return self._national(digits, shown.lstrip(" (").startswith("+"))[0]

    # ----------------------------------------------------------------- nested data
    def tree(self, v: Any, key: str = "") -> Any:
        """Every text in nested dicts and lists, keys included. Lists are changed in place: a whole case
        would be in memory twice."""
        if isinstance(v, str):
            if (about := self._keys.get(key)) is None:
                about = self._look_at_key(key)
            if not about:
                return self.text(v) if (known := self._cache.get(v)) is None else known
            if about == "ours" and (v in _OURS or _FIXED.fullmatch(v)):
                # a checksum is one of our own words, unless a check made it of something that is hidden
                return self.text(v) if any(x.kind == "hash" for x in self._index.values.get(v, ())) else v
            if about == "name" and (subject := self._words.get(_compact(fold(v[:200])[0]))):
                return self._name("name", subject)
            return self.text(v, phone=about == "phone")
        if isinstance(v, dict):
            out: dict[Any, Any] = {}
            labelled = v.get("group") == "contact" and isinstance(v.get("label"), str)
            split = self._split([(k, x) for k, x in v.items() if isinstance(x, str) and len(x) <= 64]
                                ) if len(v) > 1 else {}
            for k, x in v.items():
                new = k if not isinstance(k, str) or k in _OURS or k in _FIELDS else self.text(k)
                if new in out and new != k:         # two numbers that look the same now
                    new = next(f"{new} ({n})" for n in count(2) if f"{new} ({n})" not in out)
                out[new] = split[k] if k in split else self.tree(x, v["label"] if labelled and k == "value"
                                                                 else str(k))
            return out
        if isinstance(v, list):
            split = self._split([(i, x) for i, x in enumerate(v) if isinstance(x, str) and len(x) <= 64]
                                ) if len(v) > 1 else {}
            for i, x in enumerate(v):
                v[i] = split[i] if i in split else self.tree(x, key)
            return v
        if isinstance(v, tuple):
            return tuple(self.tree(list(v), key))
        if isinstance(v, float) and v.is_integer() and 1e6 <= abs(v) < 1e15:
            hidden = self.tree(int(v), key)
            return v if isinstance(hidden, int) else hidden
        if isinstance(v, int) and not isinstance(v, bool) and abs(v) >= 1_000_000:      # a number as a number
            shown = str(v)
            hidden = self.text(shown, phone=self._look_at_key(key) == "phone")
            return v if hidden == shown else hidden
        return v

    def _look_at_key(self, key: str) -> str:
        """What the name of a field says about its value: "ours" | "phone" | "name" | ""."""
        words = _CAMEL.sub(" ", key[:300])
        about = "ours" if key in _FIELDS \
            else "phone" if "phones" in self.mask and _PHONE_FIELD.search(words) \
            else "name" if self._words and _NAME_KEY.search(words) else ""
        if len(self._keys) >= _CACHED:
            self._keys.clear()
        self._keys[key] = about
        return about

    def _split(self, values: list[tuple[Any, str]]) -> dict[Any, str]:
        """One subject in several fields next to each other: {"first": "John", "last": "Doe"},
        ["010", "1234", "5678"]. ``values``: (key, text)."""
        if len(values) < 2:
            return {}
        out: dict[Any, str] = {}
        if self._pairs:
            there: dict[str, list[Any]] = {}
            halves = self._halves
            for k, x in values:
                w = x.lower().translate(_NO_MARKS) if x.isascii() and "%" not in x and "\\" not in x \
                    else _compact(fold(x)[0])
                if w in halves:
                    there.setdefault(w, []).append(k)
            for w, keys in there.items() if len(there) > 1 else ():
                others = self._pairs.get(w)
                if not others:
                    continue
                small, big = (there, others) if len(there) < len(others) else (others, there)
                for other in small:
                    if other in big and other != w:
                        for k in (*keys, *there[other]):
                            out[k] = self._name(*others[other])
        if "phones" in self.mask and any(len(x) <= 5 and x.isdecimal() for _, x in values):
            run: list[tuple[Any, str]] = []
            for k, x in (*values, (None, "")):
                if x.isascii() and x.isdecimal() and len(x) <= 5 \
                        or not run and x[:1] == "+" and len(x) < 5 and x[1:].isdecimal():
                    run.append((k, x))
                    continue
                if 2 <= len(run) <= 6:
                    text = "-".join(d for _, d in run)
                    if found := self._known(text, text, None) + self._clear_forms(text, False):
                        out |= dict.fromkeys((i for i, _ in run), self._name(*min(found)[2:]))
                run = []
        return out


# --------------------------------------------------------------------------- names
_NOT_A_HANDLE = _COMMON | frozenset("""
profile profiles u in id channel c people member members about videos tabs status watch playlist en ko ja de
fr es www forum forums community index php html htm asp aspx search
""".split())
_PROFILE = frozenset("profile profiles user users u in id people member members author authors channel c "
                     "add".split())
_WHO = re.compile(r"(?:user|member|screen|login|nick)?_?(?:name|id)|u|uid|user|member|profile|login|handle",
                  re.IGNORECASE)


def _handles(value: str, known: Iterable[str]) -> list[str]:
    """The name in "github:handle" or in the address of a profile; [] when the case has it as a username."""
    if "://" not in value:
        return [value.partition(":")[2].rstrip("/").rpartition("/")[2].lstrip("@~") or value]
    try:
        url = urlsplit(value)
        host = url.hostname or ""
    except ValueError:
        return [value]
    if any(unquote(p).casefold().strip("@~") in known for p in re.split(r"[/?&=:]", value) if len(p) > 2):
        return []
    path = [p.lstrip("@~") for p in unquote(url.path).split("/") if p.strip("@~ ")]
    named = [unquote(x) for q in url.query.split("&") for k, _, x in [q.partition("=")]
             if x and _WHO.fullmatch(k)]
    after = [y for x, y in zip(path, path[1:], strict=False) if x.lower() in _PROFILE]
    own = [p for p in path if p.lower() not in _NOT_A_HANDLE]
    labels = host.split(".")
    if after or named:
        found = [*after[-1:], *named]
    elif own:
        found = [re.sub(r"\.(?:html?|php|aspx?)$", "", own[-1])]
    elif path:                          # "https://x.com/news": a name that is also a word
        found = path[-1:]
    else:
        found = labels[:1] if len(labels) > 2 and labels[0] != "www" else []
    return [f for f in found if f.strip()] or [value]


def _is_common(folded: str, whole: str) -> bool:
    if folded in _COMMON or whole in _COMMON:
        return True
    if whole.isdecimal():
        return len(whole) < 6
    return len(whole) < (3 if _script(whole[:1]) in ("letter", "digit", "") else 2)


def _person(folded: str, whole: str) -> list[tuple[list[str], list[_Value]]]:
    """The ways of writing one name: "Kim Min-su", "Min-su Kim", "김민수 (Kim Minsu)"."""
    main, *rest = [p for p in re.split(r"[()\[\]/|;]", folded) if p.strip()] or [folded]
    parts = []
    for part in (main, *rest):
        # a name in two scripts is two names
        runs = [r.strip() for r in re.findall(r"[가-힣][가-힣\s·]*|[^가-힣]+", part) if _compact(r)]
        parts += [(r, part is main) for r in runs]
    out: list[tuple[list[str], list[_Value]]] = []
    for text, first in parts:
        tokens = [t for t in _NOT_ALNUM.split(text) if t]
        while len(tokens) > 1 and tokens[0] in _TITLES:
            del tokens[0]
        while len(tokens) > 1 and tokens[-1] in _TITLES:
            del tokens[-1]
        joined = "".join(tokens)
        hangul = _script(joined[0]) == "hangul"
        # what stands in brackets or in another script may be a job or a company
        if not (first and text is parts[0][0]) and not (
                len(joined) == 3 and joined[0] in _SURNAMES and joined not in _TITLES if hangul
                else len(tokens) > 1 and all(len(t) > 1 for t in tokens)):
            continue
        out.append((tokens, _orders(tokens, joined, whole, hangul)))
    return out


def _orders(tokens: list[str], joined: str, subject: str, hangul: bool) -> list[_Value]:
    def value(parts: list[str], *, apart: bool = False) -> _Value:
        w = "".join(parts)
        breaks, n = set(), 0
        for p in parts[:-1]:
            n += len(p)
            breaks.add(n)
        if len(parts) == 1 and 2 <= len(w) <= 4 and _script(w[0]) in ("hangul", "han"):
            breaks |= {1, 2} if len(w) == 4 else {1}        # after the family name
        if hangul:
            breaks = set(range(1, len(w)))
        return _Value("name", subject, w, frozenset(breaks), apart=apart, person=True,
                      common=len(parts) == 1 and _is_common(w, w), joined=len(parts) > 1 and len(w) >= 7)

    out = [value(tokens)]
    if hangul:
        if 3 <= len(joined) <= 4:
            out.append(value([joined[1:], joined[0]], apart=True))      # the given name first
            if len(joined) == 4:
                out.append(value([joined[2:], joined[:2]], apart=True))
    elif len(tokens) > 1:
        out += [value([tokens[-1], *tokens[:-1]]), value([*tokens[1:], tokens[0]])]
        if len(tokens) > 2 and len(tokens[0]) > 1 and len(tokens[-1]) > 1:
            out += [value([tokens[0], tokens[-1]]), value([tokens[-1], tokens[0]])]
    return out


def _gaps_fit(v: _Value, gaps: dict[int, int], folded: str, at: list[int]) -> bool:
    if any(g > _GAP and not (g <= 20 and folded[at[n - 1] + 1:at[n]].isspace()) for n, g in gaps.items()):
        return False
    # "K i m": every letter apart
    return gaps.keys() <= v.breaks or len(gaps) == len(v.whole) - 1 and len(v.whole) >= 3


def _korean_fits(v: _Value, folded: str, a: int, b: int, gaps: dict[int, int]) -> bool:
    """Whether the letters are the person. A longer name is, anywhere; one of two syllables can be a part of
    another word, and the given name before the family name can be the end and the beginning of two."""
    front = _script(folded[a - 1:a]) != "hangul" or _BEFORE_NAME.search(folded[max(0, a - 6):a]) is not None
    alone = _script(folded[b:b + 1]) != "hangul"
    clear = alone and re.match(r"\s?(?:씨|님)(?![가-힣])", folded[b:b + 4]) is not None \
        or not alone and _AFTER_TITLE.match(folded, b) is not None
    common = v.whole in _COMMON_KO
    after = clear or alone or (_AFTER_COMMON if common else _AFTER_NAME).match(folded, b) is not None
    if v.apart:                         # the given name first
        return front and after
    if len(v.whole) > 2:
        return not gaps or 1 in gaps or front and after
    if common:
        return clear or front and after
    return clear or after if not front else after or not gaps


def _stands_alone(v: _Value, folded: str, a: int, b: int, before: str, after: str, gaps: bool) -> bool:
    """Whether the hit is a word of its own, and not a part of a longer one."""
    first, last = _script(v.whole[0]), _script(v.whole[-1])
    if first == "han" and last == "han":
        return True
    if v.joined:
        return True
    if len(v.whole) < 4 or first == "digit" or last == "digit":
        digit_ok = False
    else:
        digit_ok = True                     # "johndoe1990"
    bad = {"letter"} if digit_ok else {"letter", "digit"}
    if v.person and len(v.whole) >= 6 and not after.isalpha() and re.search(
            r"(?<![^\W\d_])(?:mr|mrs|ms|miss|dr|prof)$", folded[max(0, a - 6):a]):
        return True                     # "mrjohndoe"
    return _script(before) not in bad and _script(after) not in bad


# --------------------------------------------------------------------------- names that are no item
_LABEL = (r"(?:(?:(?:full|first|last|family|given|legal|real|display|maiden"
          r"|middle)[ _]?)?name(?: of (?:the )?[a-z]{3,12})?"
          r"|reported by|reporter|informant|guardian|next of kin|contact person|missing(?: person)?"
          r"|suspect|victim|witness|client"
          r"|author|artist|owner(?: ?name)?|cameraownername|lastmodifiedby|by-?line|signed(?: by)?"
          r"|prepared by|sender"
          r"|recipient|father|mother|husband|wife|partner|friend|relative|patient|applicant"
          r"|investigator|officer"
          r"|이름|성명|성함|실명|본명|신고인|신고자|보호자|실종자|피해자|용의자|피의자|의뢰인|대상자"
          r"|목격자|담당자|담당|작성자|예금주|수취인"
          r"|받는\s?(?:사람|분)|보낸\s?(?:사람|이)|보내는\s?(?:사람|분)|제보자|참고인|고소인|피고인"
          r"|대표자|대표|아버지|어머니|남편|아내|배우자|친구"
          r"|지인|가족|동행인|동행자|연락인|조사자|담당\s?형사)")
_LABELLED = re.compile(rf"(?<![^\W\d_]){_LABEL}\s{{0,3}}"
                       r"(?:[(\[][^()\[\]\n]{0,20}[)\]]\s{0,2})?[:=]\s{0,10}([^\n]{1,100})")
_LABEL_ONLY = re.compile(rf"{_LABEL}\s{{0,3}}(?:[(\[].{{0,20}})?")
_ACCOUNT_LABELLED = re.compile(r"(?<![^\W\d_])(?:user ?name|login|nick ?name|handle|telegram|instagram"
                               r"|kakao(?:talk)?(?: id)?|아이디|사용자명"
                               r"|닉네임|계정|텔레그램|인스타(?:그램)?|카카오톡?(?:\s?(?:id"
                               r"|아이디))?)\s{0,3}[:=]\s{0,10}@?([\w.\-]{3,40})(?![\w@:/])")
# "Login: required", "handle: with care", "계정: 없음"
_NO_ACCOUNT = frozenset("""
none null unknown yes no not true false and or the n/a tbd
required require requires needed necessary mandatory optional with without via using through only when where
what which who this that these those here there from into onto over under again also enabled enable disabled
disable active inactive blocked locked expired invalid valid wrong correct success successful successfully
denied granted allowed forbidden accepted changed updated created deleted removed reset empty missing hidden
private public default system local remote direct redirect anonymous any every each some other others both
either neither never always sometimes unavailable available online offline pending waiting please click
sign register password error failure failed attempt attempts session page button link form screen
see same similar different first last next previous before after now today yesterday
없음 없음요 없다 없어요 없습니다 있음 있다 있어요 있습니다 필요 필요함 필수 선택 미상 모름 모릅니다 불명
확인 확인중 미확인 삭제 삭제됨 탈퇴 정지 정지됨 차단 차단됨 비공개 공개 로그인 회원가입 생성 만료 오류 실패
성공 동일 상동 해당없음
""".split())
# "File name:" is no person.
_THING = re.compile(r"(?:file|host|domain|company|product|user|folder|path|server|device|class|brand"
                    r"|model|event|project|module"
                    r"|page|site|field|app|street|파일|회사|업체|상품|제품|도메인|폴더|호스트|서버"
                    r"|사이트|기관|학교|단체|은행|모델|프로그램)[ _]?$")
_MAILBOX = re.compile(r"(?:^|[:,;\n])[ \t]{0,5}\"?([^<>\"@:,;\n]{2,60})\"?[ \t]{0,3}"
                      r"<[^<>\s@]{1,64}@[^<>\s]{1,255}>")
_NOT_A_NAME = re.compile(r"\b(?:adobe|microsoft|word|excel|canva|latex|office|hancom|google|photoshop"
                         r"|gimp|ltd|inc|gmbh|llc|corp"
                         r"|police|station|department|university|school|bank|company|university|center"
                         r"|centre)\b")
_TITLE_END = re.compile(rf"(?<=[가-힣]{{2}}){_TITLE_KO}{{1,2}}{_PARTICLE}{{0,2}}$")
_WORD_END = re.compile(rf"{_AFTER_COMMON.pattern}|[함됨중후전시요분한할된]")
_KO_GROUP = re.compile(r"(?:팀|센터|경찰서|병원|학교|회사|은행|본부|협회)$")
_NAME_FIELDS = frozenset("display_name displayname full_name fullname real_name realname artist author "
                         "ownername cameraownername lastmodifiedby by-line byline registrant_name "
                         "contact_name".split())
_AS_WRITTEN = str.maketrans({"：": ":", "﹕": ":", "＝": "=", "\u00a0": " ", "\u3000": " "})


_MAY_LABEL = re.compile(r"[^\W\d_][)\]\s]{0,4}[:=：﹕＝](?!/)|<[^<>@]{1,64}@")


def labelled_names(text: str) -> Iterator[tuple[str, str]]:
    """(type, value) for the names that stand behind a word like "Name:" in a text, or before <an address>."""
    if not _MAY_LABEL.search(text):
        return
    text = unicodedata.normalize("NFC", text[:1_000_000]).translate(_AS_WRITTEN)
    low = text.lower()
    if len(low) != len(text):           # a few capitals become two characters
        low = "".join(c.lower() if len(c.lower()) == 1 else c for c in text)
    for m in _LABELLED.finditer(low):
        if not _THING.search(low, max(0, m.start() - 12), m.start()):
            yield from (("person", n) for n in names_in(text[m.start(1):m.end(1)]))
    for m in _ACCOUNT_LABELLED.finditer(low):
        if (name := m[1].strip(".-") or m[1]) not in _NO_ACCOUNT:
            yield "username", name
    for m in _MAILBOX.finditer(text):
        yield from (("person", n) for n in names_in(m[1]))


def names_of(attrs: Any, depth: int = 0) -> Iterator[tuple[str, str]]:
    """The same for the attributes of an item: labelled fields, the author of a file, display names, texts."""
    if depth > 6:
        return
    if isinstance(attrs, dict):
        for k, v in attrs.items():
            if isinstance(v, str) and v:
                key = unicodedata.normalize("NFKC", str(k)[:80]).strip().lower()
                if key in _NAME_FIELDS or _LABEL_ONLY.fullmatch(key) and key != "name":
                    yield from (("person", n) for n in names_in(v))
                yield from labelled_names(v)
            else:
                yield from names_of(v, depth + 1)
    elif isinstance(attrs, list):
        for v in attrs:
            yield from labelled_names(v) if isinstance(v, str) else names_of(v, depth + 1)


def names_in(value: str) -> list[str]:
    """The names in the value of such a field: "Tomos Sample, 19", "모친 한도윤 (010-…)"."""
    out: list[str] = []
    for part in re.split(r"[()\[\]{}<>,;/|·:\n\t]|\d|\s-\s|\s{3,}|\.\s", value[:200])[:6]:
        words = [w for w in re.split(r"[\s_]+", part.strip(" \"'.~*#-")) if w]
        words = [w for w in words if w.strip(".").lower() not in _TITLES]
        if not words:
            continue
        if any(_script(w[0]) == "hangul" for w in words):
            korean = [w for w in words if re.fullmatch("[가-힣]+", w)]
            if len(korean) in (2, 3) and korean[0] in (*_SURNAMES, *_SURNAMES_2) \
                    and 2 <= len(joined := "".join(korean)) <= 5 and len(korean[1]) <= 3:
                out.append(joined)
                continue
            for w in korean:
                bare = _TITLE_END.sub("", w) if len(w) > 3 else w
                if bare[0] not in _SURNAMES or not 2 <= len(bare) <= 4 or bare in _TITLES \
                        or bare in _COMMON_KO or _KO_GROUP.search(bare):
                    continue
                # "이지은" is a name, "전화로 연락함" is not
                if len(korean) == 1 or len(bare) > 2 and (
                        bare[:2] not in _COMMON_KO or not _WORD_END.fullmatch(bare[2:])
                        or bare[0] in "김이박최정강조윤장임한" and bare[2:] in "은이아"):
                    out.append(bare)
        elif _script(words[0][0]) == "han":
            out += [w for w in words[:1] if 2 <= len(w) <= 6]
        else:
            name = [w for w in words if re.fullmatch(r"[^\W\d_][\w.'’\-]*", w)][:5]
            low = " ".join(name).lower()
            if name and len(name) == len(words) and all(w[0].isupper() or not w[0].islower() or w.lower() in (
                    "de", "van", "von", "der", "da", "la", "al", "bin", "ibn", "di") for w in name) \
                    and not _NOT_A_NAME.search(low) and not all(w in _COMMON for w in low.split()) \
                    and len(low) > 2:
                out.append(" ".join(name))
    return out
