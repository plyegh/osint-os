from pathlib import Path

import pytest

from osint_os.catalog import parser as P

FIX = Path(__file__).parent / "fixtures" / "README-excerpt.md"


@pytest.fixture(scope="module")
def parsed():
    items, report = P.parse_readme(P.read_readme(FIX))
    return {i["name"]: i for i in items}, items, report


def test_counts_and_malformed_rows_skipped(parsed):
    by_name, items, report = parsed
    # 3 malformed rows: no link, javascript: URL, URL with userinfo
    assert report["skipped_rows"] == 3
    assert "Evil" not in by_name and "Creds" not in by_name
    assert all(i["url"].startswith(("http://", "https://")) for i in items)
    assert len(items) == report["rows"] - report["skipped_rows"]


def test_ids_unique_and_stable(parsed):
    _, items, _ = parsed
    ids = [i["id"] for i in items]
    assert len(ids) == len(set(ids))
    again, _ = P.parse_readme(P.read_readme(FIX))
    assert ids == [i["id"] for i in again]
    whois = [i["id"] for i in items if i["name"] == "Whois Thing"]
    assert whois == ["whois-thing", "whois-thing-other-example-net"]


def test_category_from_toc_and_subcategory_from_nearest_heading(parsed):
    by_name, _, _ = parsed
    assert by_name["Alive Map"]["category"] == "Maps, Geolocation and Transport"
    assert by_name["Alive Map"]["subcategory"] == "Nature"
    assert by_name["River Tool"]["subcategory"] == "Nature / Hydrology"
    # "#### Search engines" under Telegram must not jump to the top-level "Search engines"
    assert by_name["TgSearch"]["category"] == "Messengers"
    assert by_name["TgSearch"]["subcategory"] == "Telegram / Search engines"
    # TOC sub-entry of Domain/IP/Links although the parent has no heading
    assert by_name["Whois Thing"]["category"] == "Domain/IP/Links"
    # heading anchor differs from TOC anchor, matched by title
    assert by_name["FaceFinder"]["category"] == "Image Search"
    assert by_name["FaceFinder"]["subcategory"] == "Face search"
    assert by_name["Leakix"]["category"] == "Search engines"


def test_dead_marker(parsed):
    by_name, _, _ = parsed
    assert "dead" in by_name["Dead Map"]["flags"]
    assert by_name["Dead Map"]["markers"] == ["dead"]
    assert "dead" not in by_name["Alive Map"]["flags"]


def test_kinds_and_github_repo(parsed):
    by_name, _, _ = parsed
    assert by_name["River Tool"]["kind"] == "github"
    assert by_name["River Tool"]["github"] == {"repo": "acme/river-tool"}
    assert by_name["Repo Tool"]["github"] == {"repo": "Owner/Repo-Tool"}
    assert by_name["TgSearch"]["kind"] == "bot"
    assert by_name["Ext Helper"]["kind"] == "extension"
    assert by_name["Chrome Ext"]["kind"] == "extension"
    assert by_name["Alive Map"]["kind"] == "web"
    assert by_name["Alive Map"]["github"] is None


def test_wrapped_and_untrailed_rows(parsed):
    by_name, _, _ = parsed
    assert by_name["Wrapped Row"]["description"] == (
        "first part of a description that continues on the next line")
    assert by_name["No Trailing Pipe"]["description"] == "description without trailing pipe"


def test_control_and_bidi_chars_stripped_and_capped(parsed):
    by_name, items, _ = parsed
    for it in items:
        for field in ("name", "description"):
            assert not any(ord(c) < 32 or 0x7f <= ord(c) < 0xa0 for c in it[field])
            assert "\u202e" not in it[field]
    assert "CtrlName" in "".join(by_name) or "Ctrl Name" in by_name
    assert len(by_name["Long"]["description"]) <= P.MAX_DESC


def test_input_types(parsed):
    by_name, _, _ = parsed
    assert "geo" in by_name["Alive Map"]["input_types"]
    assert "geo" in by_name["River Tool"]["input_types"]
    assert {"domain", "ip"} <= set(by_name["Whois Thing"]["input_types"])
    assert "email" in by_name["Mail Checker"]["input_types"]
    assert "image" in by_name["FaceFinder"]["input_types"]
    assert all(t in P.ENTITY_TYPES for i in parsed[1] for t in i["input_types"])


def test_policy_flags(parsed):
    by_name, _, _ = parsed
    assert "face-recognition" in by_name["FaceFinder"]["flags"]
    assert "leak-db" in by_name["BreachLook"]["flags"]
    assert "leak-db" not in by_name["Leakix"]["flags"]          # vuln search engine, not a breach DB
    assert "paid" in by_name["Mail Checker"]["flags"]
    assert "registration" in by_name["Repo Tool"]["flags"]


def test_build_catalog_source_block():
    cat = P.build_catalog(P.read_readme(FIX), commit="bc0d81924d678b4fb5347e5fed86947098d866e1",
                          parsed_at="2026-12-09T00:00:00+00:00")
    src = cat["source"]
    assert src["repo"] == "cipher387/osint_stuff_tool_collection"
    assert src["license"] == "GPL-3.0"
    assert len(src["readme_sha256"]) == 64
    with pytest.raises(ValueError):
        P.build_catalog("x", commit="$(rm -rf /)")


def test_size_limit():
    with pytest.raises(ValueError):
        P.parse_readme("a" * (P.MAX_README_BYTES + 1))


@pytest.mark.parametrize("url,ok", [
    ("https://example.com/a", True),
    ("http://example.com", True),
    ("javascript:alert(1)", False),
    ("data:text/html,x", False),
    ("ftp://example.com", False),
    ("https://u:p@example.com", False),
    ("https://exa mple.com", False),
    ("https://" + "a" * 3000 + ".com", False),
])
def test_safe_url(url, ok):
    assert (P.safe_url(url) is not None) is ok


@pytest.mark.parametrize("url,repo", [
    ("https://github.com/a/b", "a/b"),
    ("https://github.com/a/b.git", "a/b"),
    ("https://github.com/a/b/tree/main/x", "a/b"),
    ("https://github.com/topics/osint", None),
    ("https://github.com/a", None),
    ("https://gist.github.com/a/123", None),
])
def test_github_repo(url, repo):
    assert P.github_repo(url) == repo
