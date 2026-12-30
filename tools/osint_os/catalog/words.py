"""What the search text of the tools page means: Korean task words, phrases and the entity types they are about.

``read`` turns the tokens of a question into words for the English catalog. A Korean word becomes a pattern of the
English ones, matched at the beginning of a word; up to four letters: the whole word (car, not carbon).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

Word = str | re.Pattern[str]

#: Korean task words -> what the English catalog calls it
SYNONYMS: dict[str, tuple[str, ...]] = {
    "사진": ("photo", "image", "picture"), "이미지": ("image", "photo", "picture"),
    "역이미지": ("reverse image", "image search"), "그림": ("image", "picture"),
    "촬영정보": ("exif", "metadata"), "메타데이터": ("metadata", "exif"),
    "조작": ("fake", "manipulat", "forensic", "edited", "error level"), "합성": ("fake", "deepfake", "manipulat",
     "generated"),
    "딥페이크": ("deepfake", "ai-generated", "ai generated"),
    "영상": ("video",), "동영상": ("video",), "비디오": ("video",), "자막": ("subtitle", "transcript"),
    "소리": ("sound", "audio"), "음성": ("audio", "voice", "speech"), "음악": ("music", "song"),
    "지도": ("map",), "위치": ("location", "geolocation", "geotag", "coordinates"), "좌표": ("coordinates",),
    "거리뷰": ("street view",), "로드뷰": ("street view",), "위성": ("satellite",), "위성사진": ("satellite",),
    "날씨": ("weather",), "그림자": ("shadows", "shadowmap", "suncalc", "sun position", "position of the sun"),
    "산불": ("fire", "wildfire"), "웹캠": ("webcam", "camera"), "전쟁": ("war", "conflict"),
    "사람": ("people search", "person search", "people directory", "find people", "search people",
     "search for people", "name variant",
             "white pages", "information about people", "people by"), "이름": ("name",), "실종": ("missing p",
              "people search"), "실종자": ("missing p", "people search"),
    "아이디": ("username", "nickname"), "닉네임": ("nickname", "username"), "사용자명": ("username", "nickname"),
    "계정": ("account", "profile"), "프로필": ("profile",),
    "소셜": ("social",), "인스타그램": ("instagram",), "인스타": ("instagram",), "페이스북": ("facebook",),
    "트위터": ("twitter",), "유튜브": ("youtube",), "틱톡": ("tiktok",), "텔레그램": ("telegram",),
    "디스코드": ("discord",), "레딧": ("reddit",), "링크드인": ("linkedin",), "깃허브": ("github",),
    "왓츠앱": ("whatsapp",), "댓글": ("comment",), "삭제된": ("deleted",), "해시태그": ("hashtag",),
    "도메인": ("domain",), "아이피": ("ip address", "ip"), "서브도메인": ("subdomain",),
    "웹사이트": ("website", "web site"), "홈페이지": ("website", "web site"), "링크": ("link", "url"),
    "단축주소": ("short", "unshort", "redirect"), "피싱": ("phishing", "malicious", "scam"),
    "악성코드": ("malware", "malicious", "virus"), "인증서": ("certificate",), "후이즈": ("whois",),
    "회사": ("compan", "corporate"), "기업": ("compan", "corporate"),
    "사업자": ("business", "company regist", "corporate regist"), "법인": ("corporate", "company regist"),
    "은행": ("bank",), "계좌": ("bank", "iban"), "계좌번호": ("bank", "iban"), "상표": ("trademark", "brand"),
    "로고": ("logo",), "특허": ("patent",), "입찰": ("tender", "procurement"), "수출입": ("import", "export",
     "shipment"),
    "부동산": ("real estate", "property", "cadastral"),
    "전화": ("phone",), "전화번호": ("phone",), "휴대폰": ("phone", "imei"), "이메일": ("email", "e-mail"),
    "메일": ("email", "e-mail"), "연락처": ("contact", "phone", "email"),
    "암호화폐": ("crypto", "bitcoin", "blockchain"), "코인": ("crypto", "coin", "bitcoin"),
    "가상화폐": ("crypto", "bitcoin"), "비트코인": ("bitcoin",), "이더리움": ("ethereum",), "지갑": ("wallet",),
    "블록체인": ("blockchain",),
    "보관": ("archive", "archiv"), "아카이브": ("archive",), "옛날페이지": ("web archive", "wayback", "cache"),
    "옛페이지": ("web archive", "wayback", "cache"), "신문": ("newspaper",), "캡처": ("screenshot", "capture"),
    "뉴스": ("news",), "팩트체크": ("fact check", "fact-check", "factcheck"), "논문": ("paper", "scien", "research"),
    "비행기": ("flight", "aircraft", "planefinder", "airplane"), "항공": ("flight", "aircraft", "aviation"),
    "항공기": ("aircraft", "flight"), "공항": ("airport",), "배": ("ship", "vessel", "marine"),
    "선박": ("ship", "vessel", "marine"), "항구": ("port",), "기차": ("train", "rail", "railway"), "철도": ("rail",
     "railway", "train"),
    "버스": ("bus",), "자동차": ("vehicle", "car", "cars"), "차량": ("vehicle", "car", "cars"),
    "번호판": ("license plate", "licence plate", "number plate", "plates"), "차대번호": ("vin",),
    "번역": ("translat",), "문서": ("document", "pdf"), "파일": ("file",), "글꼴": ("font",),
    "검색엔진": ("search engine",),
    "다크웹": ("darknet", "dark web", "deepweb", "onion"), "코드": ("code",), "데이터": ("data", "database",
     "dataset"),
    "인물": ("people", "person"), "프사": ("profile pic", "avatar"),
    "사이트": ("website", "web site"), "누리집": ("website", "web site"), "웹페이지": ("web page", "webpage",
     "website"),
    "페이지": ("web page", "webpage", "page"), "사기": ("scam", "fraud", "phishing", "malicious"), "가짜": ("fake",
     "deepfake", "scam"),
    "스미싱": ("phishing", "malicious", "scam"), "스팸": ("spam", "scam"), "바이러스": ("virus", "malware",
     "malicious"),
    "날짜": ("date", "timestamp", "exact time"), "시간": ("time",), "주소": ("address",), "번호": ("number",),
    "글자": ("ocr", "text recogni", "recognizing"), "글씨": ("ocr", "handwrit", "text recogni"),
    "손글씨": ("handwrit",),
    "게시물": ("post", "posts"), "게시글": ("post", "posts"), "글": ("post", "posts", "tweets"), "트윗": ("tweet",),
    "쇼핑": ("shopping", "amazon"), "상품": ("product",), "바코드": ("barcode",), "큐알": ("qr",),
    "컨테이너": ("container",), "화물": ("container", "shipment"), "무역": ("trade", "import", "export", "shipment"),
    "지하철": ("metro", "public transport"), "대중교통": ("public transport", "transit"), "항공편": ("flight",),
    "여객선": ("ship", "cruise"), "잠수함": ("submarine",), "군사": ("military",), "군용기": ("military",),
    "지진": ("hazards", "earthquake"), "태풍": ("hurricane", "storm"), "홍수": ("flood",), "번개": ("lightning",),
    "정전": ("power outage",), "바다": ("ocean", "sea", "marine"), "산": ("mountain",), "식물": ("plant",),
    "동물": ("animal",),
    "건물": ("building",), "와이파이": ("wifi",), "기지국": ("cell tower",), "라디오": ("radio",),
    "범죄": ("crime", "crimemapping"), "테러": ("terror",), "재난": ("disaster", "hazards"),
    "제재": ("sanction",), "주식": ("invest",), "대표자": ("director", "officer"), "직원": ("employee",),
    "거래내역": ("transaction",), "거래": ("transaction",), "송금": ("transaction",),
    "카드": ("card",), "배경": ("background",), "제거": ("remov",), "화질": ("resolution", "enhance", "upscal"),
    "모자이크": ("blur",),
    "다운로드": ("download",), "저장": ("save", "download", "archive"), "확대": ("resolution", "enhance", "upscal"),
    "번역기": ("translat",), "족보": ("genealog",), "책": ("book",),
    "묘지": ("death",), "사망": ("death",), "노래": ("song", "music"), "목소리": ("voice", "speech"),
    "영화": ("movie",), "드라마": ("series", "movie"), "게임": ("game", "gamer"), "앱": ("app", "apps", "apk"),
    "어플": ("app", "apps", "apk"),
    "블루스카이": ("bluesky",), "마스토돈": ("mastodon",), "스냅챗": ("snapchat",), "핀터레스트": ("pinterest",),
    "트위치": ("twitch",), "위챗": ("wechat",), "웨이보": ("weibo",), "에스엔에스": ("social media",),
    "구글": ("google",), "위키백과": ("wikipedia",), "아마존": ("amazon",), "블로그": ("blog",),
    "카메라": ("camera", "webcam"), "팔로워": ("follower",), "아이피주소": ("ip address", "ip"),
}

#: Several words that together ask for one thing: (pattern, what the catalog calls it, entity types).
#: The first that fits counts. The pattern sees the question in lower case with single spaces.
PHRASES: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    (r"(같은|비슷한|똑같은|유사한?) ?(사진|이미지|그림)|(사진|이미지) ?(출처|원본)|(사진|이미지)으?로 ?(검색|찾기)",
     ("reverse image", "image search", "reverse search"),
     ("image",)),
    (r"(사진|이미지) ?(속 ?)?(찍은 ?)?(어디|장소|촬영지|위치)(에서|에|서|인지)?( ?(찍\S*|촬영\S*))?",
     ("ai geolocation", "photo was taken", "picture was taken", "photo location", "geolocation from",
      "gps location", "location finder"),
     ("image",)),
    (r"(ai|인공지능|에이아이)(가|로)? ?(만든|생성|제작)?(한|된)? ?(사진|이미지|그림)|(사진|이미지) ?(ai|합성|조작)( ?여부)?",
     ("ai image detect", "ai-image", "isgenai", "made by ai", "c2pa", "image forensic", "image #forensic",
      "deepfake"),
     ("image",)),
    (r"(유튜브|틱톡|영상|동영상) ?(영상|동영상)? ?(올린|업로드|게시|촬영)? ?(날짜|시각|게시일|업로드일)",
     ("upload date", "uploaded or recording", "video metadata", "time of publication", "info about video",
      "find youtube video", "video info"),
     ("url",)),
    (r"사업자 ?(등록)? ?번호|법인 ?(등록)? ?번호",
     ("company regist", "corporative regist", "business regist", "official regist", "national regist",
      "official company regist", "registration number", "vat number", "vat checker"),
     ("organization",)),
    (r"(사기|피싱|가짜|위험한|수상한|의심\S*) ?(사이트|홈페이지|링크|주소|쇼핑몰|url)"
     r"|(사이트|홈페이지|링크|쇼핑몰)[이가은는을를]? ?(사기|피싱|가짜|위험|수상|의심)",
     ("phish", "scam", "malicious", "malware detection", "typosquat"),
     ("url", "domain")),
    (r"(예전|옛날?|과거|사라진|지워진|삭제된|없어진) ?(홈페이지|웹사이트|사이트|웹페이지|페이지)",
     ("web archive", "wayback", "old versions", "webarchive", "archived"),
     ("domain", "url")),
    (r"(삭제된?|지운|지워진|사라진) ?(글|게시물|게시글|댓글|트윗|영상|동영상|포스트)",
     ("deleted", "removed content"),
     ("url",)),
    (r"(홈페이지|웹사이트|사이트|도메인) ?(주인|소유자|운영자|만든 ?사람|등록자)",
     ("whois", "same owner", "likely builders"),
     ("domain", "url")),
    (r"(이메일|메일)( ?주소)? ?(주인|소유자|보낸 ?사람|누구)",
     ("gravatar", "avatar api", "email header", "emails header", "email address", "spoofed email",
      "username to email"),
     ("email",)),
    (r"(수상한|모르는|스팸|사기|보이스피싱|보이스 피싱) ?(전화)? ?번호|(전화|휴대폰|핸드폰)( ?번호)? ?(주인|누구|스팸)|보이스 ?피싱",
     ("phone",),
     ("phone",)),
    (r"(자동차|차량|차) ?(등록)? ?(번호판?|넘버)",
     ("license plate", "licence plate", "number plate", "plates", "venicle number"),
     ()),
    (r"(ip|아이피) ?주소",
     ("ip address", "ip lookup", "ip geolocation", "ip2location", "ipinfo", "asn"),
     ("ip",)),
    (r"(배|선박) ?이름",
     ("ship", "vessel"),
     ("vessel",)),
    (r"(뉴스|소문|주장) ?(사실|진짜|가짜)|가짜 ?뉴스",
     ("fact check", "fact-check", "factcheck"),
     ("keyword",)),
    (r"(사진|이미지) ?(속 ?)?(글자|글씨|텍스트)",
     ("ocr", "text recogni", "recognizing handwrit", "handwrit"),
     ("image",)),
    (r"(사진|이미지) ?(찍은 ?)?(날짜|시간|정보)|(사진|이미지)[이은을]? ?언제( ?찍\S*)?( ?건지| ?거야)?",
     ("exif", "metadata"),
     ("image",)),
)

#: What a word is about. A WEAK word only counts when no other one does: ``배 위치`` is about the ship.
TYPES: dict[str, tuple[str, ...]] = {
    **dict.fromkeys(("사진", "이미지", "그림", "역이미지", "촬영정보", "메타데이터", "조작", "합성", "딥페이크", "글자", "글씨", "손글씨"),
                    ("image",)),
    **dict.fromkeys(("영상", "동영상", "비디오", "자막", "유튜브", "틱톡", "게시물", "게시글", "댓글", "링크", "단축주소"), ("url",)),
    **dict.fromkeys(("좌표", "거리뷰", "로드뷰", "위성", "위성사진", "날씨", "그림자", "건물"), ("geo",)),
    **dict.fromkeys(("사람", "인물", "실종", "실종자"), ("person", "username")), "이름": ("person",),
    **dict.fromkeys(("아이디", "닉네임", "사용자명", "계정", "프로필", "소셜", "에스엔에스", "인스타그램", "인스타", "페이스북", "트위터",
                     "텔레그램", "디스코드", "레딧", "링크드인", "깃허브", "블루스카이", "마스토돈"), ("username",)),
    **dict.fromkeys(("도메인", "서브도메인", "인증서", "후이즈"), ("domain",)), "아이피": ("ip",), "아이피주소": ("ip",),
    **dict.fromkeys(("웹사이트", "홈페이지", "사이트", "누리집", "웹페이지", "피싱", "스미싱", "옛날페이지", "옛페이지"), ("domain", "url")),
    **dict.fromkeys(("악성코드", "바이러스"), ("hash", "url")), "파일": ("file",), "문서": ("file",),
    **dict.fromkeys(("회사", "기업", "사업자", "법인", "상표", "대표자"), ("organization",)),
    "제재": ("organization", "person", "vessel", "crypto_address"),
    **dict.fromkeys(("전화", "전화번호", "휴대폰", "스팸"), ("phone",)), "이메일": ("email",), "메일": ("email",),
    "연락처": ("phone", "email"),
    **dict.fromkeys(("암호화폐", "코인", "가상화폐", "비트코인", "이더리움", "지갑", "블록체인"), ("crypto_address",)),
    **dict.fromkeys(("비행기", "항공", "항공기", "항공편", "군용기"), ("aircraft",)),
    **dict.fromkeys(("배", "선박", "여객선"), ("vessel",)),
    **dict.fromkeys(("뉴스", "팩트체크"), ("keyword",)),
}
#: the same for names that people write in Latin letters
LATIN: dict[str, tuple[str, ...]] = {
    "ip": ("ip",), "url": ("url",), "dns": ("domain",), "whois": ("domain",), "exif": ("image",),
    "imo": ("vessel",), "mmsi": ("vessel",),
    "sns": ("username",), "email": ("email",), "e-mail": ("email",), "asn": ("asn",),
    "btc": ("crypto_address",),
}
WEAK: dict[str, tuple[str, ...]] = {
    "위치": ("geo", "image"), "지도": ("geo",), "보관": ("domain", "url"), "아카이브": ("domain", "url"),
    "주소": ("domain", "url"),
    "번호": ("phone",), "사기": ("url", "domain", "phone"), "가짜": ("image", "url"),
}

#: words of a question that say nothing about the tool
FILLERS = frozenset("""
읽기 보는 알고 검색 검색하기 찾기 조회 조회하기 확인 확인하기 도구 툴 프로그램 추적 추적하기 분석 분석하기 판별 판별기 감별 구별 구분 검사 감정 진위 여부 보기 알아보기 알아내기
찾는 찾아 찾아줘 찾고 싶어 싶어요 싶은데 하는 법 방법 어떻게 어디 어디서 어디에서 어딘지 언제 누구 누군지 누가 무엇 뭐 뭔지 무슨 어떤 찍었는지 찍은
있는지 인지 맞는지 진짜 진짜인지 정보 관련 무료 온라인 좀 내 이 그 저 것 해줘 알려줘 하기 해주는 주인 소유자 속 같은 실시간 현재 지금
""".split())
_PARTICLES = ("에서는", "에서", "으로", "에게", "한테", "까지", "부터", "인지", "이나", "이랑", "하고", "을", "를", "이", "가",
              "은", "는", "의", "에", "로", "와", "과", "도", "만", "랑", "나")

#: Asked for, and OSINT OS does not do it (guidelines, section 6): no list, rather than one
#: that seems to answer.
_POLICY = re.compile(
    r"(얼굴|안면)(?! ?(을 )?(모자이크|가리기|흐리))|비밀 ?번호|패스워드|비번|유출|도청|신상 ?(털|정보)|흥신소|뒷조사|심부름센터|주민 ?(등록)? ?번호"
    r"|가입(한|된) ?(사이트|계정|서비스|곳)|가입 ?(여부|조회|확인)"
    r"|(전화|휴대폰|핸드폰|휴대전화|폰|사람|남편|아내|애인|남자친구|여자친구|남친|여친)( ?번호)?(으로|로|의)? ?(실시간 ?)?위치")
#: Asked for, and the source list has nothing for it. The words count as understood.
_NO_TOOL = re.compile(r"택배|운송장|송장|소포|등기부 ?등본|등기부|(?:부동산 ?)?등기|토지 ?대장|건축물 ?대장|카카오톡|카톡|네이버|당근마켓|중고나라")
_HANGUL = re.compile(r"[가-힣]")


@dataclass(slots=True)
class Question:
    words: list[Word] = field(default_factory=list)
    types: list[str] = field(default_factory=list)      # best first
    ignored: list[str] = field(default_factory=list)
    none: str | None = None                             # "policy" | "no_tool"


def _pattern(english: tuple[str, ...], also: str = "") -> re.Pattern[str]:
    parts = [rf"\b{re.escape(w)}" + (r"s?\b" if len(w) < 5 else "") for w in english]
    return re.compile("|".join([*parts, re.escape(also)] if also else parts))


def _latin(token: str) -> Word:
    """As typed; a very short word at the beginning of a word only (ip, not ship)."""
    return re.compile(rf"\b{re.escape(token)}") if len(token) < 4 and token.isalnum() else token


def _split(token: str) -> list[str] | None:
    """The known words in ``token``, longest first (전화번호조회, 유튜브영상을); None when a part is not known."""
    if token in SYNONYMS:
        return [token]
    if not token or token in FILLERS or token in _PARTICLES:
        return []
    for n in range(len(token) - 1, 0, -1):
        head = token[:n]
        # one letter (배, 글, 책) is a word only by itself or before a particle, never the beginning of an
        # unknown word
        if head in SYNONYMS and (n > 1 or token[n:] in _PARTICLES) or n > 1 and head in FILLERS:
            rest = _split(token[n:])
            if rest is not None:
                return [head, *rest] if head in SYNONYMS else rest
    return None


def read(tokens: list[str]) -> Question:
    """What the question means. With no word understood it is searched as typed."""
    out = Question()
    text = " ".join(tokens)
    if not _HANGUL.search(text):
        out.words = [_latin(t) for t in tokens]
        out.types = list(dict.fromkeys(x for t in tokens for x in LATIN.get(t, ())))
        return out
    if _POLICY.search(text):
        out.none = "policy"
        return out
    absent = [m[0] for m in _NO_TOOL.finditer(text)]
    text = _NO_TOOL.sub(" ", text)
    strong: list[str] = []
    weak: list[str] = []
    for pattern, english, types in PHRASES:
        if m := re.search(rf"(?<![가-힣a-z0-9])(?:{pattern})", text):
            out.words.append(_pattern(english))
            strong += types
            text = f"{text[:m.start()]} {text[m.end():]}"
            break
    unknown: list[str] = []
    known = 0
    for token in text.split():
        if not _HANGUL.search(token):
            out.words.append(_latin(token))
            strong += LATIN.get(token, ())
            continue
        parts = _split(token)
        if parts is None:
            unknown.append(token)
        for word in parts or ():
            out.words.append(_pattern(SYNONYMS[word], word))
            known += word not in WEAK
            strong += TYPES.get(word, ())
            weak += WEAK.get(word, ())
    if absent and not strong and not known:
        return Question(ignored=unknown, none="no_tool")
    if out.words:
        out.ignored = absent + unknown
    else:
        out.words = list(unknown or tokens)
    out.types = list(dict.fromkeys(strong or weak))
    return out
