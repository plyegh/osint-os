"""``api.suggest``: a question gets tools for what it asks, a name those for names."""
from __future__ import annotations

import pytest

from osint_os import api

NONSENSE = {"clinicaltrials.gov", "TLDR", "AcademicTree", "Hacker News Algolia"}


def names(q: str, **kw) -> set[str]:
    return {x["name"] for x in api.suggest(q, **kw)}


@pytest.mark.parametrize("q", ["이 쇼핑몰이 가짜인지 확인하고 싶어요", "가짜 쇼핑몰 확인", "사기 쇼핑몰 신고 이력 확인"])
def test_a_question_about_a_fake_shop(q) -> None:
    got = names(q, limit=10)
    assert "CheckPhishAI" in got and not got & NONSENSE


def test_a_question_that_is_not_understood_gets_nothing() -> None:
    assert names("오늘 저녁에 무엇을 먹을까 합니다") == set()


def test_a_name_gets_tools_for_names() -> None:
    people = names("John Smith", limit=50)
    assert people and people == names("김철수 이영희", limit=50)
    assert "Investing.com" not in names("한들바람 주식회사", limit=50)         # 주식 alone is a share


def test_the_limit_and_the_category() -> None:
    rows = api.suggest("가짜 쇼핑몰 확인", limit=50)
    one = rows[0]["category"]
    assert len(api.suggest("가짜 쇼핑몰 확인", limit=2)) == 2
    assert {x["category"] for x in api.suggest("가짜 쇼핑몰 확인", category=one.upper())} == {one}
