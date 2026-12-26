"""Languages of the text recognition (contract M5): a case setting, checked against what is installed."""
from __future__ import annotations

import pytest

from osint_os.core import ocr_langs
from osint_os.core.case import Case
from osint_os.core.importer import import_case


@pytest.fixture
def tessdata(tmp_path, monkeypatch) -> None:
    d = tmp_path / "tesseract-ocr" / "5" / "tessdata"
    d.mkdir(parents=True)
    for name in ("eng", "kor", "chi_sim", "chi_sim_vert", "rus", "cym", "osd", "equ", "bad name"):
        (d / f"{name}.traineddata").touch()
    monkeypatch.setattr(ocr_langs, "TESSDATA", (f"{tmp_path}/tesseract-ocr/*/tessdata",))


@pytest.fixture
def case(tmp_path, cfg) -> Case:
    with Case.create(tmp_path / "cases", "o", config=cfg) as c:
        yield c


def test_languages(tessdata) -> None:
    rows = ocr_langs.languages()
    assert [r["id"] for r in rows] == ["eng", "kor", "jpn", "chi_sim", "chi_tra", "rus", "ukr", "ara", "cym"]
    assert {r["id"] for r in rows if r["installed"]} == {"eng", "kor", "chi_sim", "rus", "cym"}
    assert rows[1] == {"id": "kor", "name": "Korean", "name_ko": "한국어", "installed": True}


def test_setting(tessdata, case) -> None:
    assert case.settings["ocr_langs"] == ["eng", "kor"]
    case.update_settings(ocr_langs=["rus", "eng", "rus"], actor="gui")
    assert case.settings["ocr_langs"] == ["rus", "eng"]
    assert case._runtime().case_settings["ocr_langs"] == ["rus", "eng"]         # what the modules get
    assert case.audit()[-1]["params"] == {"ocr_langs": ["rus", "eng"]}
    for bad in ([], ["eng", "kor", "rus", "cym"], ["jpn"], ["osd"], ["../x"], "eng", 5, [1], ["eng\n"],
                [["eng"]]):
        with pytest.raises((ValueError, TypeError)):
            case.update_settings(ocr_langs=bad)
    assert case.settings["ocr_langs"] == ["rus", "eng"]


@pytest.mark.parametrize(("stored", "kept"), [(["jpn", "eng"], ["jpn", "eng"]), (["-l", "x"], ["eng", "kor"]),
                                              ("eng", ["eng", "kor"]), ([["a"]], ["eng", "kor"])])
def test_import(case, tmp_path, cfg, stored, kept) -> None:
    case.store.set_settings({"ocr_langs": stored})
    root = tmp_path / "other"
    name = import_case(root, case.export(tmp_path / "a.tar.zst"), name="n", actor="cli")
    with Case.open(root, name, config=cfg) as c:
        assert c.settings["ocr_langs"] == kept
