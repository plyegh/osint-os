import json

import pytest

import osint_os.catalog as C
from osint_os.catalog import enrich as E


def item(id_, types, flags=(), stars=None, pushed=None, integration=None, category="Cat", name=None,
         desc=""):
    return {
        "id": id_, "name": name or id_, "url": f"https://{id_}.example/", "description": desc,
        "category": category, "subcategory": None, "input_types": list(types), "kind": "web",
        "github": ({"repo": f"o/{id_}", "stars": stars, "pushed_at": pushed, "archived": False}
                   if stars is not None else None),
        "flags": list(flags), "integration": integration,
    }


@pytest.fixture
def cat():
    return {"source": {}, "items": [
        item("plain", ["domain"]),
        item("popular", ["domain"], stars=50000, pushed="2026-12-01T00:00:00Z"),
        item("gem", ["domain"], flags=["hidden-gem"], stars=100, pushed="2026-11-01T00:00:00Z"),
        item("wrapped", ["domain"], integration={"module": "infra.x"}),
        item("planned", ["domain"], integration={"tool": "y", "planned": True}),
        item("dead", ["domain"], flags=["dead"], integration={"module": "infra.z"}),
        item("leak", ["email", "domain"], flags=["leak-db"], integration={"module": "x"}),
        item("face", ["image"], flags=["face-recognition"]),
        item("creds", ["domain"], flags=["credentials"]),
        item("generic", ["domain", "email", "phone", "username", "ip"]),
        item("mail", ["email"], category="Emails", desc="find breach of email"),
    ]}


def ids(rows):
    return [r["id"] for r in rows]


def test_suggest_ranking(cat):
    out = ids(C.suggest_for_types(["domain"], catalog=cat))
    assert out[:3] == ["wrapped", "planned", "gem"]
    assert out.index("popular") < out.index("plain")
    assert out.index("plain") < out.index("generic")     # specialised before generic


def test_suggest_policy_exclusions(cat):
    for types in (["domain"], ["email"], ["image"], ["domain", "email", "image"]):
        out = ids(C.suggest_for_types(types, limit=100, catalog=cat))
        assert not {"leak", "face", "creds", "dead"} & set(out)


def test_suggest_category_limit_and_empty(cat):
    assert ids(C.suggest_for_types(["email"], category="emails", catalog=cat)) == ["mail"]
    assert len(C.suggest_for_types(["domain"], limit=2, catalog=cat)) == 2
    assert C.suggest_for_types([], catalog=cat) == []
    assert C.suggest_for_types(["domain"], limit=-5, catalog=cat) == []


def test_results_are_copies(cat):
    out = C.suggest_for_types(["domain"], catalog=cat)
    out[0]["flags"].append("tampered")
    assert "tampered" not in [f for i in cat["items"] for f in i["flags"]]


def test_search(cat):
    assert ids(C.search("gem", catalog=cat))[0] == "gem"
    assert "leak" not in ids(C.search("leak", catalog=cat))
    assert "leak" in ids(C.search("leak", include_restricted=True, catalog=cat))
    assert C.search("   ", catalog=cat) == []
    assert ids(C.search("breach email", catalog=cat)) == ["mail"]


def test_stats(cat):
    st = C.stats(cat)
    assert st["items"] == 11
    assert st["restricted"] == 3
    assert st["by_flag"]["dead"] == 1
    assert st["by_category"]["Emails"] == 1


def test_load_and_cache(tmp_path, cat):
    p = tmp_path / "catalog.json"
    p.write_text(json.dumps(cat))
    a = C.load(p)
    assert C.load(p) is a
    assert len(a["items"]) == 11
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"nope": 1}))
    with pytest.raises(ValueError):
        C.load(bad)


def test_shipped_catalog_invariants():
    data = C.load(C.REPO_PATH)
    items = data["items"]
    assert data["source"]["license"] == "GPL-3.0"
    assert len({i["id"] for i in items}) == len(items) > 1000
    for it in items:
        assert it["kind"] in {"web", "github", "extension", "bot", "other"}
        if C.RESTRICTED_FLAGS & set(it["flags"]):
            assert "hidden-gem" not in it["flags"]
    for t in ("domain", "email", "username", "image", "geo", "phone", "ip"):
        for r in C.suggest_for_types([t], limit=50, catalog=data):
            assert not C.RESTRICTED_FLAGS & set(r["flags"]) and "dead" not in r["flags"]


# ---------------------------------------------------------------- enrich (offline)
def test_batch_queries_respect_length():
    repos = [f"owner{i}/repository-name-{i}" for i in range(40)]
    batches = E.batch_queries(repos)
    assert sum(len(b) for b in batches) == 40
    for b in batches:
        assert len(" ".join(f"repo:{r}" for r in b)) <= E.QUERY_MAX


def test_fetch_github_uses_cache_and_splits_on_422():
    cache = {"version": 1, "repos": {"a/cached": {}}, "missing": {}, "pypi": {}}
    calls = []

    def fake(q):
        calls.append(q)
        if "repo:bad/x" in q and q.count("repo:") > 1:
            raise E.SearchError("Validation Failed", status=422)
        if "repo:bad/x" in q:
            raise E.SearchError("Validation Failed", status=422)
        return {"items": [{"full_name": r.split(":", 1)[1], "stargazers_count": 5, "pushed_at": "2026-01-01T00:00:00Z",
                           "archived": False, "fork": False, "license": {"spdx_id": "MIT"}, "language": "Go"}
                          for r in q.split()]}

    E.fetch_github(["a/cached", "b/one", "bad/x"], cache, fake, pause=0)
    assert all("a/cached" not in q for q in calls)
    assert cache["repos"]["b/one"]["license"] == "MIT"
    assert "bad/x" in cache["missing"]
    n = len(calls)
    E.fetch_github(["a/cached", "b/one", "bad/x"], cache, fake, pause=0)
    assert len(calls) == n                                   # fully cached → no new queries


def test_pypi_repo_match_rejects_squatters():
    assert E.pypi_matches_repo({"project_urls": {"Source": "https://github.com/Soxoj/Maigret"}}, "soxoj/maigret")
    assert not E.pypi_matches_repo({"home_page": "https://github.com/someone/maigret-fake"}, "soxoj/maigret")
    assert not E.pypi_matches_repo({"home_page": "https://github.com/soxoj/maigret2"}, "soxoj/maigret")


def test_kali_packages_parse(tmp_path):
    p = tmp_path / "Packages"
    p.write_text("Package: foo-doc\nVersion: 1\nHomepage: https://github.com/o/foo\n\n"
                 "Package: foo\nVersion: 1.2-0kali1\nHomepage: https://github.com/o/foo/\n\n"
                 "Package: bar\nVersion: 3\nHomepage: https://bar.example\n")
    assert E.parse_kali_packages(p) == {"o/foo": {"package": "foo", "version": "1.2-0kali1"}}


def test_annotate_guards_wrong_repo_rows():
    cat = {"items": [item("favihunter", ["url"], name="FAVIHUNTER"),
                     item("munitions", ["geo"], name="Open Source Munitions Portal")]}
    for it in cat["items"]:
        it["github"] = {"repo": "eremit4/favihunter"}
    gems = {"gems": [{"name": "favihunter", "repo": "eremit4/favihunter", "recommendation": "module",
                      "integration": {"module": "infra.favicon_hash", "planned": True}},
                     {"name": "linkonly", "repo": "x/y", "recommendation": "link"}]}
    E.annotate(cat, gems, None)
    fav, mun = cat["items"]
    assert "hidden-gem" in fav["flags"] and fav["integration"]["module"] == "infra.favicon_hash"
    assert "hidden-gem" not in mun["flags"] and mun["integration"] is None


# ---------------------------------------------------------------- what is really in the OS
def test_same_link_is_shown_once():
    rows = [item(i, ["domain"], stars=s, pushed="2026-12-01T00:00:00Z", desc="finder")
            for i, s in (("a", 5), ("b", 500), ("c", 50))]
    rows[0]["url"], rows[1]["url"] = "https://github.com/x/y/", "https://github.com/x/y"
    cat = {"items": rows}
    for found in (C.suggest_for_types(["domain"], catalog=cat), C.search("finder", catalog=cat)):
        assert ids(found) == ["b", "c"]                      # the best of the two
    assert ids(C.suggest_for_types(["domain"], limit=2, catalog=cat)) == ["b", "c"]    # the limit is filled


def test_shipped_catalog_names_only_what_exists():
    from osint_os.modules import REGISTRY
    root = C.REPO_PATH.parents[2]
    lock = json.loads((root / "installer/tools.lock.json").read_text())["tools"]
    on_demand = {t["name"] for t in lock if t.get("version") and t.get("status") != "planned"}
    data = C.load(C.REPO_PATH)
    integrated = [it for it in data["items"] if it["integration"]]
    assert {it["id"] for it in integrated} >= {"gallery-dl", "waymore", "exif-py", "opensquat"}
    for it in integrated:
        integ = it["integration"]
        assert integ["planned"] in (True, False), it["id"]
        if integ["planned"]:                                 # can be added with `osint tools install`
            assert integ["tool"] in on_demand, it["id"]
        else:                                                # "Built in" in Studio
            assert integ["module"] in REGISTRY, it["id"]
    # catalog.json is what the two source files say
    again = json.loads(json.dumps(data))
    for it in again["items"]:
        it["integration"] = None
    folder = C.REPO_PATH.parent
    E.annotate(again, *(json.loads((folder / f).read_text()) for f in ("hidden-gems.json", "integrations.json")))
    assert again["items"] == data["items"]
    for t in ("username", "account", "domain", "url"):
        urls = [r["url"] for r in C.suggest_for_types([t], limit=30, catalog=data)]
        assert len(urls) == len(set(urls)) == 30
