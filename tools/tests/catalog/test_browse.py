"""The tools page (contract G2): groups, filters, Korean task words, and what is never in it."""
from __future__ import annotations

import pytest

from osint_os import catalog
from osint_os.catalog import groups, policy, words

ITEMS = catalog.load(catalog.REPO_PATH)["items"]


def _everything(**kw) -> list[dict]:
    out, total = [], 1
    while len(out) < total:
        got = catalog.browse(offset=len(out), limit=500, **kw)
        total = got["total"]
        out += got["items"]
    return out


def test_every_category_is_in_a_group_or_left_out_on_purpose() -> None:
    there = {i["category"] for i in ITEMS}
    assert there == set(groups.CATEGORY) | set(groups.LEFT_OUT)
    assert not set(groups.CATEGORY) & set(groups.LEFT_OUT)
    sections = {(i["category"], i["subcategory"]) for i in ITEMS}
    assert set(groups.SECTION) | set(groups.SECTIONS_LEFT_OUT) <= sections
    assert set(groups.ITEMS_LEFT_OUT) <= {i["url"].rstrip("/") for i in ITEMS}
    assert set(groups.CATEGORY.values()) | set(groups.SECTION.values()) == set(catalog.GROUPS)
    assert groups.group_of("A heading of next year", None) == "other"


def test_never_restricted_dead_or_left_out() -> None:
    shown = _everything()
    assert len(shown) > 1500
    for i in shown:
        assert not {"dead", *catalog.RESTRICTED_FLAGS} & set(i["flags"]), i["name"]
        assert i["category"] not in groups.LEFT_OUT and "ace search" not in (i["subcategory"] or "")
        assert i["url"].startswith(("http://", "https://"))
    links = {i["url"].rstrip("/") for i in shown}
    assert len(links) == len(shown) and not links & set(groups.ITEMS_LEFT_OUT)
    for q in ("face recognition", "pimeyes", "dehashed", "breach", "password hash cracker", "얼굴"):
        assert all(not set(i["flags"]) & catalog.RESTRICTED_FLAGS for i in _everything(q=q))
    assert catalog.browse(q="pimeyes")["total"] == 0


def test_groups_are_counted_without_the_chosen_one() -> None:
    whole = catalog.browse()
    assert list(whole["groups"]) == list(catalog.GROUPS) and min(whole["groups"].values()) > 0
    photo = catalog.browse(group="photo")
    assert photo["groups"] == whole["groups"] and photo["total"] == whole["groups"]["photo"]
    assert {groups.group_of(i["category"], i["subcategory"]) for i in _everything(group="photo")} == {"photo"}
    some = catalog.browse(q="telegram", free=True)
    assert some["groups"]["people"] == catalog.browse(q="telegram", free=True, group="people")["total"]


def test_filters_and_pages() -> None:
    assert all("paid" not in i["flags"] for i in _everything(free=True))
    assert all("registration" not in i["flags"] for i in _everything(no_signup=True))
    assert {i["kind"] for i in _everything(kind="extension")} == {"extension"}
    assert all({"phone", "email"} & set(i["input_types"]) for i in _everything(types=["phone", "email"]))
    first, second = catalog.browse(limit=5), catalog.browse(offset=5, limit=5)
    assert len(first["items"]) == len(second["items"]) == 5 and first["total"] == second["total"]
    assert not {i["id"] for i in first["items"]} & {i["id"] for i in second["items"]}
    assert catalog.browse(offset=10**6)["items"] == [] and catalog.browse(limit=0)["items"] == []
    for bad in ({"group": "faces"}, {"kind": "exe"}):
        with pytest.raises(ValueError):
            catalog.browse(**bad)


@pytest.mark.parametrize(("q", "word"), [
    ("번호판", "plate"), ("역이미지", "image"), ("역이미지 검색", "image"), ("전화번호조회", "phone"),
    ("사업자", "business"), ("위성 사진", "satellite"), ("선박", "ship"), ("암호화폐 지갑", "wallet"),
])
def test_korean_task_words(q: str, word: str) -> None:
    got = catalog.browse(q=q, limit=20)["items"]
    assert got
    hits = [i for i in got if word in f"{i['name']} {i['description']} {i['category']} {i['subcategory']}".lower()]
    assert len(hits) * 2 > len(got), [i["name"] for i in got]


def test_every_synonym_finds_something() -> None:
    """A word that leads to an empty page is worse than no synonym."""
    assert [w for w in words.SYNONYMS if not catalog.browse(q=w, limit=1)["total"]] == []


def test_the_shared_catalog_is_not_handed_out() -> None:
    catalog.browse(limit=1)["items"][0]["flags"].append("x")
    assert "x" not in catalog.browse(limit=1)["items"][0]["flags"]


def test_restricted_words_in_the_description_of_a_shown_item_are_known() -> None:
    """Upstream text is the only hint for a tool that nobody flagged; a new one must be looked at."""
    import re
    bad = re.compile(r"password (?:crack|brute)|brute ?passwords?|stealer log|face search|facial recognition|combo ?list")
    assert [i["name"] for i in _everything() if bad.search(f"{i['name']} {i['description']}".lower())] == []


def test_every_tools_step_of_a_guide_shows_something() -> None:
    from osint_os.core import guides
    steps = [(g["id"], s["action"]) for g in guides.load() for s in g["steps"]
             if (s.get("action") or {}).get("kind") == "tools"]
    assert steps
    assert [(i, a) for i, a in steps if not catalog.browse(q=a.get("q", ""), group=a["group"],
        limit=1)["total"]] == []


# ------------------------------------------------------------- what the search text means
# (docs/contracts/catalog.md)
@pytest.mark.parametrize(("q", "types", "one_of"), [
    ("사진 어디서 찍었는지", ["image"], "GeoLocator"),
    ("같은 사진 찾기", ["image"], "TinEye"),
    ("사업자등록번호 조회", ["organization"], "Corporative Registry Catalog"),
    ("홈페이지 주인", ["domain", "url"], "WhoisFreaks"),
    ("옛날 홈페이지", ["domain", "url"], "WayMore"),
    ("사기 사이트 확인", ["url", "domain"], "CheckPhishAI"),
    ("스팸 번호", ["phone"], "Phone Variant Search"),
    ("삭제된 글", ["url"], "Deleted Tweet Finder V1.7"),
    ("이메일 주인", ["email"], "Hashtray"),
    ("유튜브 영상 날짜", ["url"], "Youtube Lookup"),
    ("AI 사진 판별", ["image"], "AI Image Detection"),
    ("차 번호 조회", [], "WorldLicensePlates"),
    ("배 위치", ["vessel"], "Vesselfinder.com"),
    ("비행기 추적", ["aircraft"], "ADS-b.nl"),
    ("회사 확인", ["organization"], "Company Records"),
    ("사람 찾기", ["person", "username"], "GoFindWho People Search"),
    ("유튜브영상을 찾고 싶어요", ["url"], "Find YouTube Video"),
    ("ip 주소 조회", ["ip"], "IP2Location.io"),
])
def test_everyday_questions(q: str, types: list[str], one_of: str) -> None:
    got = catalog.browse(q=q, limit=60)
    assert got["types"] == types and got["none"] is None and not got["ignored"]
    assert one_of in [i["name"] for i in got["items"]]


@pytest.mark.parametrize(("q", "why"), [
    ("택배 조회", "no_tool"), ("등기부등본", "no_tool"), ("부동산 등기 조회", "no_tool"),
    ("얼굴로 사람 찾기", "policy"), ("휴대폰 위치추적", "policy"), ("비밀번호 유출 확인", "policy"),
    ("이메일로 가입한 사이트", "policy"),
])
def test_an_empty_list_says_why(q: str, why: str) -> None:
    got = catalog.browse(q=q)
    assert (got["none"], got["total"], got["items"], got["types"]) == (why, 0, [], [])
    assert set(got["groups"].values()) == {0}


def test_unknown_words_do_not_empty_the_list() -> None:
    known, more = catalog.browse(q="번호판"), catalog.browse(q="뷁뷁 번호판을")
    assert more["ignored"] == ["뷁뷁"] and more["total"] == known["total"] > 0
    assert catalog.browse(q="xyzzy photo")["ignored"] == ["xyzzy"]
    alone = catalog.browse(q="뷁뷁")
    assert alone["total"] == 0 and alone["ignored"] == [] and alone["none"] is None
    assert catalog.browse(q="얼굴 모자이크")["none"] is None       # hiding a face is not looking for one


def test_types_and_words_fit_together() -> None:
    from osint_os.core.entities import ENTITY_TYPES
    assert set(words.TYPES) | set(words.WEAK) <= set(words.SYNONYMS)
    named = [*words.TYPES.values(), *words.WEAK.values(), *words.LATIN.values(),
        *(p[2] for p in words.PHRASES)]
    assert {t for types in named for t in types} <= ENTITY_TYPES


# ------------------------------------------------------------- policy (guidelines, section 6)
def test_policy_ids_exist() -> None:
    assert set(policy.RESTRICTED) | set(policy.DEAD) <= {i["id"] for i in ITEMS}


def test_restricted_and_dead_hold_per_address() -> None:
    closed = {policy.link(i["url"]) for i in ITEMS if catalog.is_restricted(i) or catalog.is_dead(i)}
    assert "besticon.herokuapp.com" in closed
    shown = _everything()
    assert [i["id"] for i in shown if policy.link(i["url"]) in closed] == []
    types = ["phone", "email", "username", "image", "person", "domain", "url"]
    assert [i["id"] for i in catalog.suggest_for_types(types,
        limit=500) if policy.link(i["url"]) in closed] == []
    for q in ("osint.sx", "defastra", "favicon finder", "telegram phone number checker"):
        assert catalog.browse(q=q)["total"] == 0 or not {policy.link(i["url"]) for i in catalog.browse(q=q)["items"]} & closed


def test_a_second_entry_of_a_restricted_address_is_restricted() -> None:
    base = {"description": "", "category": "Emails", "subcategory": None, "input_types": ["email"],
        "kind": "web", "github": None,
            "integration": None}
    data = {"items": [
        {**base, "id": "a", "name": "a", "url": "https://www.Leak.example/", "flags": ["leak-db"]},
        {**base, "id": "b", "name": "b", "url": "http://leak.example#top", "flags": []},
        {**base, "id": "c", "name": "c", "url": "https://leak.example/other", "flags": []}]}
    assert [i["id"] for i in catalog.browse(catalog=data)["items"]] == ["c"]
    assert [i["id"] for i in catalog.search("email", catalog=data)] == ["c"]
    assert [i["id"] for i in catalog.suggest_for_types(["email"], catalog=data)] == ["c"]
    assert catalog.stats(data)["restricted"] == 2
