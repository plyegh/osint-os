from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from osint_os import cli
from osint_os.catalog import browse
from osint_os.core import guides
from osint_os.core.case import Case

HANGUL = re.compile(r"[가-힣]")
ABOUT_PEOPLE = ("missing-person", "username", "contact")


@pytest.fixture
def case(tmp_path: Path):
    with Case.create(tmp_path / "cases", "demo") as c:
        yield c


def texts(g: dict):
    yield from (g[k] for k in ("title", "about", "warning") if k in g)
    for s in g["steps"]:
        yield s["title"]
        yield s["help"]


# ---------------------------------------------------------------- what ships
def test_files_and_list_are_the_same() -> None:
    assert sorted(p.stem for p in guides.DIR.iterdir()) == sorted(guides.IDS) and len(guides.IDS) == 10


@pytest.mark.parametrize("gid", guides.IDS)
def test_shipped_guide(gid: str) -> None:
    g = guides.read(guides.DIR / f"{gid}.json")         # strict: types, modules, groups, both languages
    assert 5 <= len(g["steps"]) <= 9
    assert g["steps"][-1].get("action") == {"kind": "report"}
    for t in texts(g):
        assert HANGUL.search(t["ko"]) and not HANGUL.search(t["en"])
        assert not re.search(r"(습니다|입니다|하십시오)", t["ko"])       # one voice: 해요체
    for s in g["steps"]:
        a = s.get("action", {})
        if a.get("kind") == "tools":
            assert browse(a.get("q", ""), group=a["group"])["total"] > 0


def test_load_gives_all_in_order() -> None:
    assert [g["id"] for g in guides.load()] == list(guides.IDS)


@pytest.mark.parametrize("gid", ABOUT_PEOPLE)
@pytest.mark.parametrize(("lang", "words"), [
    ("en", ("police", "112", "local emergency number", "contact", "public information only")),
    ("ko", ("경찰", "112", "현지 긴급 전화번호", "연락", "공개된 정보만"))])
def test_guides_about_people_begin_with_safety(gid: str, lang: str, words: tuple[str, ...]) -> None:
    g = guides.localized(guides.get(gid), lang)
    assert all(w in g["warning"] for w in words)
    assert "112" in g["steps"][0]["help"]


def test_phishing_guide_never_visits_the_site() -> None:
    from osint_os.modules import REGISTRY
    for s in guides.get("phishing")["steps"]:
        a = s.get("action", {})
        assert a.get("type") != "url" and a.get("kind") != "tools"
        if a.get("kind") == "run":              # named modules only, none of them touches the target
            mods = [REGISTRY[m] for m in a["modules"]]
            assert all(m.level == "passive" and not m.resolves_target for m in mods)


def test_direct_modules_only_where_the_step_says_so() -> None:
    from osint_os.modules import REGISTRY
    direct = {(g["id"], s["id"]) for g in guides.load() for s in g["steps"]
              for m in s.get("action", {}).get("modules", []) if REGISTRY[m].level != "passive"}
    assert direct == {("website", "visit"), ("video-claim", "post")}


# ---------------------------------------------------------------- the strict check
def good() -> dict:
    t = {"en": "a", "ko": "가"}
    return {"id": "x", "title": t, "about": t, "start_types": ["geo"],
            "steps": [{"id": "one", "title": t, "help": t, "action": {"kind": "run", "type": "geo",
                                                                      "modules": ["media.sun"]}}]}


def test_check_accepts_the_contract() -> None:
    assert guides.check(good(), "x") == good()


@pytest.mark.parametrize("bad", [
    {"extra": 1}, {"id": "y"}, {"title": {"en": "a"}}, {"title": {"en": "a", "ko": ""}}, {"about": "a"},
    {"title": {"en": "a", "ko": "가", "de": "a"}}, {"warning": None},
    {"about": {"en": "a\u202e", "ko": "가"}},
    {"start_types": []}, {"start_types": ["nope"]}, {"start_types": [["geo"]]}, {"steps": []}, {"steps": [1]},
])
def test_check_refuses_a_bad_guide(bad: dict) -> None:
    with pytest.raises(ValueError):
        guides.check({**good(), **bad}, "x")


@pytest.mark.parametrize("action", [
    None, {}, {"kind": "open_url"}, {"kind": ["run"]}, {"kind": "note", "text": "x"}, {"kind": "run"},
    {"kind": "run", "type": "nope"}, {"kind": "run", "type": "geo", "modules": []},
    {"kind": "run", "type": "geo", "modules": ["media.nope"]},
    {"kind": "run", "type": "geo", "modules": ["infra.dns"]},           # does not take this type
    {"kind": "run", "type": "domain", "modules": ["infra.dnsrecon"]},   # active
    {"kind": "tools", "group": "nope"}, {"kind": "tools", "group": ["map"]}, {"kind": "tools"},
    {"kind": "tools", "group": "map", "q": ""},
])
def test_check_refuses_a_bad_action(action) -> None:
    g = good()
    g["steps"][0]["action"] = action
    with pytest.raises(ValueError):
        guides.check(g, "x")


def test_repeated_step_and_repeated_key(tmp_path: Path) -> None:
    g = good()
    g["steps"] *= 2
    with pytest.raises(ValueError, match="repeated"):
        guides.check(g, "x")
    f = tmp_path / "x.json"
    f.write_text('{"id": "x", "id": "x"}')
    with pytest.raises(ValueError, match="twice"):
        guides.read(f)


def test_a_bad_file_is_left_out(tmp_path: Path, monkeypatch) -> None:
    for gid in guides.IDS[1:]:
        (tmp_path / f"{gid}.json").write_bytes((guides.DIR / f"{gid}.json").read_bytes())
    (tmp_path / f"{guides.IDS[1]}.json").write_text("{")
    monkeypatch.setattr(guides, "DIR", tmp_path)
    guides._loaded.cache_clear()
    try:
        assert [g["id"] for g in guides.load()] == list(guides.IDS[2:])
        with pytest.raises(LookupError):
            guides.get(guides.IDS[1])
    finally:
        guides._loaded.cache_clear()


def test_callers_cannot_change_the_guides() -> None:
    guides.load()[0]["steps"].clear()
    guides.get("crypto")["title"]["en"] = "x"
    assert guides.load()[0]["steps"] and guides.get("crypto")["title"]["en"] != "x"


# ---------------------------------------------------------------- progress
def test_tick_and_undo_are_audited(case: Case) -> None:
    assert guides.progress(case, "crypto") == {} == guides.all_progress(case)
    guides.set_step(case, "crypto", "proof", True, "gui")
    first = guides.progress(case, "crypto")
    assert first["proof"]["done"] is True and first["proof"]["ts"] > 0
    guides.set_step(case, "crypto", "proof", True, "gui")       # nothing new, nothing to audit
    assert guides.progress(case, "crypto") == first
    guides.set_step(case, "crypto", "proof", False, "cli")
    assert guides.all_progress(case)["crypto"]["proof"]["done"] is False
    rows = [r for r in case.audit() if r["action"] == "guide.step"]
    assert sorted((r["actor"], r["params"]["done"]) for r in rows) == [("cli", False), ("gui", True)]
    assert rows[0]["params"]["guide"] == "crypto" and rows[0]["params"]["step"] == "proof"
    assert case.verify_audit()[0]


@pytest.mark.parametrize(("gid", "step"), [("nope", "proof"), ("crypto", "nope"), ("../crypto", "proof")])
def test_unknown_ids_are_refused(case: Case, gid: str, step: str) -> None:
    with pytest.raises(LookupError):
        guides.set_step(case, gid, step, True, "cli")
    assert guides.all_progress(case) == {}


def test_only_the_investigator_ticks(case: Case) -> None:
    with pytest.raises(PermissionError):
        guides.set_step(case, "crypto", "proof", True, "ai:claude")
    assert guides.progress(case, "crypto") == {}
    assert any(r["action"] == "guide.step" and r["result"].startswith("denied") for r in case.audit())
    with pytest.raises(TypeError):
        guides.set_step(case, "crypto", "proof", 1, "cli")  # type: ignore[arg-type]


@pytest.mark.parametrize("raw", ["null", "[]", '"x"', "7", '{"crypto": []}', '{"crypto": {"proof": true}}',
                                 '{"crypto": {"proof": {"done": 1, "ts": 1}}}', "{broken", "[" * 100_000,
                                 '{"nope": {"proof": {"done": true, "ts": 1}}}',
                                 '{"crypto": {"nope": {"done": true, "ts": 1}}}'])
def test_odd_stored_data_counts_as_nothing(case: Case, raw: str) -> None:
    with case.store.tx() as c:
        c.execute("INSERT INTO settings(key, value_json) VALUES ('guides', ?)", (raw,))
    assert guides.all_progress(case) == {}
    guides.set_step(case, "crypto", "proof", True, "cli")       # and it can be written over
    assert [(g, list(steps)) for g, steps in guides.all_progress(case).items()] == [("crypto", ["proof"])]


@pytest.mark.parametrize("ts", ["NaN", "Infinity", "-1", '"x"', "null", "true", "1" + "0" * 400])
def test_a_tick_with_an_odd_time_stays(case: Case, ts: str) -> None:
    with case.store.tx() as c:
        c.execute("INSERT INTO settings(key, value_json) VALUES ('guides', ?)",
                  (f'{{"crypto": {{"proof": {{"done": true, "ts": {ts}}}}}}}',))
    assert guides.progress(case, "crypto") == {"proof": {"done": True, "ts": 0.0}}


def test_import_does_not_take_the_ticks_over(case: Case, tmp_path: Path) -> None:
    from osint_os.core.importer import import_case
    guides.set_step(case, "crypto", "proof", True, "cli")
    archive = case.export(tmp_path / "x.tar.zst")
    name = import_case(tmp_path / "other", archive, actor="cli")
    with Case.open(tmp_path / "other", name) as c:
        assert guides.all_progress(c) == {}


# ---------------------------------------------------------------- CLI
def run(capsys, *argv: str) -> tuple[int, str, str]:
    rc = cli.main(list(argv))
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


def test_cli(capsys) -> None:
    rc, out, _ = run(capsys, "guide")
    assert rc == 0 and all(i in out for i in guides.IDS)
    rc, out, _ = run(capsys, "guide", "list", "--json", "--lang", "ko")
    assert rc == 0 and [json.loads(x)["id"] for x in out.splitlines()] == list(guides.IDS)
    rc, out, _ = run(capsys, "guide", "show", "website", "--lang", "ko")
    assert rc == 0 and HANGUL.search(out) and "-m infra.http_fingerprint --direct" in out
    assert run(capsys, "guide", "show", "nope")[0] == 2
    for bad in (["show"], ["done", "crypto"], ["list", "x"], ["show", "crypto", "--undo"]):
        assert run(capsys, "guide", *bad)[0] == 1


def test_cli_ticks(capsys) -> None:
    assert run(capsys, "case", "new", "demo")[0] == 0
    rc, out, _ = run(capsys, "guide", "done", "crypto", "proof", "--case", "demo")
    assert rc == 0 and "1/7" in out
    assert "[x] 2." in run(capsys, "guide", "show", "crypto", "--case", "demo")[1]
    rc, out, _ = run(capsys, "guide", "show", "crypto", "--case", "demo", "--json")
    assert json.loads(out)["progress"]["proof"]["done"] is True
    assert run(capsys, "guide", "done", "crypto", "proof", "--undo", "--case", "demo")[0] == 0
    assert "[x]" not in run(capsys, "guide", "show", "crypto", "--case", "demo")[1]
    assert run(capsys, "guide", "done", "crypto", "nope", "--case", "demo")[0] == 2
