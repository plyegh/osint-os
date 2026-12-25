"""Ten task groups over the upstream categories, and Korean task words for the search (contract G2).

A category missing from both CATEGORY and LEFT_OUT fails the tests, so a new upstream heading is a decision and
never a silent gap. SECTION moves single subheadings to the group where a person would look for them.
"""
from __future__ import annotations

GROUPS = ("photo", "map", "people", "domain", "company", "contact", "crypto", "archive", "transport", "other")

CATEGORY: dict[str, str] = {
    "Image Search": "photo", "Image Analyze": "photo", "Video editing and analyze": "photo",
    "Sound indefication and analyze": "photo", "Sound search and analyze": "photo",
    "Maps, Geolocation and Transport": "map",
    "Social Media": "people", "Messengers": "people", "Nicknames": "people",
    "Domain/IP/Links": "domain", "IOT": "domain",
    "Company information search": "company", "Bank information search": "company",
    "Brand/trademark information search": "company", "Tender/shipment information search": "company",
    "Advertisment intelligence": "company", "Real estate": "company",
    "Emails": "contact", "MBOX files": "contact", "Phone numbers": "contact",
    "Universal Contact Search and Leaks Search": "contact",
    "Cryptocurrencies": "crypto", "NFT": "crypto",
    "Archives": "archive", "Web capturing tools": "archive",
    "Amazon": "other", "Apps and programs": "other", "Browser analyze": "other", "Code": "other",
    "Databases and data analyzes": "other", "Datasets": "other", "Factchecking": "other", "Files": "other",
    "IMEI and serial numbers": "other", "Keywords, trends, news analytics": "other",
    "Language/translation tools": "other", "Movies": "other", "My Projects": "other", "Netflix": "other",
    "Online OS Emulators": "other", "Routine/Data Extraction Automation": "other", "Science": "other",
    "Search engines": "other", "Text Analyze": "other", "Tools collections/toolkits": "other",
    "Virtual Machines/Linux distributions": "other", "Visualization tools": "other",
}

#: (category, subcategory) -> another group than the rest of the category
SECTION: dict[tuple[str, str], str] = {
    ("Maps, Geolocation and Transport", "Aviation"): "transport",
    ("Maps, Geolocation and Transport", "Maritime"): "transport",
    ("Maps, Geolocation and Transport", "Railway"): "transport",
    ("Maps, Geolocation and Transport", "Transport"): "transport",
    ("Maps, Geolocation and Transport", "Military tracking"): "transport",
    ("Domain/IP/Links", "Dorks/Pentest/Vulnerabilities"): "other",
    ("Domain/IP/Links", "Wordlists generators"): "other",
}

#: category -> why nothing of it is on the tools page
LEFT_OUT: dict[str, str] = {
    "Passwords": "use of other people's credentials (guidelines, section 6)",
    "Sock Puppets": "makes up people, faces and card numbers; it finds nothing",
    "NOOSINT tools": "not for investigations, as the source list itself says",
    "IDs": "takes apart national identity numbers, which OSINT OS never looks up",
}
SECTIONS_LEFT_OUT: dict[tuple[str, str], str] = {
    ("Image Search", "Face search"): "face recognition",
    ("Image Analyze", "Face recognition and detection"): "face recognition",
}

#: single items that carry no restricted flag although their own description says what they do; by link
ITEMS_LEFT_OUT: dict[str, str] = {
    "https://github.com/nodauf/GoMapEnum": "tries passwords",
    "https://github.com/mnismt/CompressedCrack": "tries passwords",
}

#: Korean task words -> what the English catalog calls it. Matched at the beginning of
#: a word; up to four letters: the whole word (car, not carbon).
SYNONYMS: dict[str, tuple[str, ...]] = {
    "사진": ("photo", "image", "picture"), "이미지": ("image", "photo", "picture"),
    "역이미지": ("reverse image", "image search"), "그림": ("image", "picture"),
    "촬영정보": ("exif", "metadata"), "메타데이터": ("metadata", "exif"),
    "조작": ("fake", "manipulat", "forensic", "edited"), "합성": ("fake", "deepfake", "manipulat", "generated"),
    "딥페이크": ("deepfake", "ai-generated", "ai generated"),
    "영상": ("video",), "동영상": ("video",), "비디오": ("video",), "자막": ("subtitle", "transcript"),
    "소리": ("sound", "audio"), "음성": ("audio", "voice", "speech"), "음악": ("music", "song"),
    "지도": ("map",), "위치": ("location", "geolocation", "geotag", "coordinates"), "좌표": ("coordinates",),
    "거리뷰": ("street view",), "로드뷰": ("street view",), "위성": ("satellite",), "위성사진": ("satellite",),
    "날씨": ("weather",), "그림자": ("shadows", "shadowmap", "suncalc", "sun position", "position of the sun"),
    "산불": ("fire", "wildfire"), "웹캠": ("webcam", "camera"), "전쟁": ("war", "conflict"),
    "사람": ("people", "person"), "이름": ("name",), "실종": ("missing p", "people search"),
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
    "회사": ("company", "compan", "corporate", "business"), "기업": ("company", "compan", "corporate", "business"),
    "사업자": ("business", "company regist", "corporate regist"), "법인": ("corporate", "company regist"),
    "은행": ("bank",), "계좌": ("bank", "iban"), "상표": ("trademark", "brand"),
    "로고": ("logo",), "특허": ("patent",), "입찰": ("tender", "procurement"), "수출입": ("import", "export", "shipment"),
    "부동산": ("real estate", "property"),
    "전화": ("phone",), "전화번호": ("phone",), "휴대폰": ("phone", "imei"), "이메일": ("email", "e-mail"),
    "메일": ("email", "e-mail"), "연락처": ("contact", "phone", "email"),
    "암호화폐": ("crypto", "bitcoin", "blockchain"), "코인": ("crypto", "coin", "bitcoin"),
    "가상화폐": ("crypto", "bitcoin"), "비트코인": ("bitcoin",), "이더리움": ("ethereum",), "지갑": ("wallet",),
    "블록체인": ("blockchain",),
    "보관": ("archive", "archiv"), "아카이브": ("archive",), "옛날페이지": ("web archive", "wayback", "cache"),
    "옛페이지": ("web archive", "wayback", "cache"), "신문": ("newspaper",), "캡처": ("screenshot", "capture"),
    "뉴스": ("news",), "팩트체크": ("fact check", "fact-check", "factcheck"), "논문": ("paper", "scien", "research"),
    "비행기": ("flight", "aircraft", "plane"), "항공": ("flight", "aircraft", "aviation"),
    "항공기": ("aircraft", "flight"), "공항": ("airport",), "배": ("ship", "vessel", "marine"),
    "선박": ("ship", "vessel", "marine"), "항구": ("port",), "기차": ("train", "rail", "railway"), "철도": ("rail", "railway", "train"),
    "버스": ("bus",), "자동차": ("vehicle", "car", "cars"), "차량": ("vehicle", "car", "cars"),
    "번호판": ("license plate", "licence plate", "number plate", "plates"), "차대번호": ("vin",),
    "번역": ("translat",), "문서": ("document", "pdf"), "파일": ("file",), "글꼴": ("font",), "검색엔진": ("search engine",),
    "다크웹": ("darknet", "dark web", "deepweb", "onion"), "코드": ("code",), "데이터": ("data", "database", "dataset"),
}

#: words of a question that say nothing about the tool
FILLERS = ("검색", "찾기", "조회", "확인", "도구", "사이트", "프로그램", "추적", "분석")


def words_for(token: str) -> tuple[str, ...]:
    """English words for a Korean one, also when it is written together with a filler (전화번호조회)."""
    if token in SYNONYMS:
        return SYNONYMS[token]
    for f in FILLERS:
        if token.endswith(f) and token.removesuffix(f) in SYNONYMS:
            return SYNONYMS[token.removesuffix(f)]
    return ()


def group_of(category: str, subcategory: str | None, url: str = "") -> str | None:
    """Task group, or None for what stays out of the tools page. A heading that is new in a data update of the
    catalog is shown under ``other``."""
    key = (category, subcategory or "")
    if category in LEFT_OUT or key in SECTIONS_LEFT_OUT or url.rstrip("/") in ITEMS_LEFT_OUT:
        return None
    return SECTION.get(key) or CATEGORY.get(category, "other")
