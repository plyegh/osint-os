"""media.signature. The signed fixtures were made with a throw-away key of a test issuer
(c2pa_test_root.pem, "OSINT OS test only") that is on no list."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FakeContext, run_module
from real_tools import RealContext, need

from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules.media import _c2pa_tool, signature
from osint_os.modules.media.signature import TRUST_DIR, Signature, trust_lists, verdict

FIXTURES = Path(__file__).parent / "fixtures"
GOOD = ["assertion.dataHash.match", "claimSignature.insideValidity", "claimSignature.validated"]
TRUSTED = [*GOOD, "signingCredential.trusted"]
UNTRUSTED = "signingCredential.untrusted"


def picture(path: Path) -> Entity:
    return Entity("image", path.name, attrs={"path": str(path)})


@pytest.mark.parametrize(("success", "failure", "want"), [
    (TRUSTED, [], ("valid", "")),
    (TRUSTED, ["cawg.x509.untrusted"], ("valid", "")),
    (GOOD, [UNTRUSTED], ("unknown_signer", "not_listed")),
    (GOOD, [], ("unknown_signer", "not_listed")),
    (TRUSTED, ["signingCredential.ocsp.revoked"], ("unknown_signer", "revoked")),
    (TRUSTED, ["signingCredential.expired"], ("unknown_signer", "expired")),
    ([x for x in TRUSTED if "inside" not in x], [], ("unknown_signer", "expired")),
    (TRUSTED, ["signingCredential.invalid"], ("unknown_signer", "invalid")),
    (TRUSTED, ["timeStamp.mismatch"], ("unknown_signer", "not_listed")),
    (TRUSTED, ["assertion.dataHash.mismatch"], ("altered", "")),
    ([], ["claimSignature.mismatch", UNTRUSTED], ("altered", "")),
    (TRUSTED, ["claim.hardBindings.missing"], ("altered", "")),
    (TRUSTED, ["something.new"], ("altered", "")),
])
def test_verdict(success, failure, want):
    assert verdict({"success": success, "failure": failure}) == want


def test_verdict_without_proof_is_no_verdict():
    with pytest.raises(ModuleError):
        verdict({"success": ["signingCredential.trusted"], "failure": []})
    assert verdict({"success": GOOD, "failure": [UNTRUSTED]}, listed=False)[1] == "no_list"


def test_trust_list_is_the_pinned_one(tmp_path):
    signers, stamps, date = trust_lists()
    source = json.loads((TRUST_DIR / "source.json").read_text())
    assert date == source["retrieved"] and source["license"] == "CC-BY-4.0"
    assert signers.count(b"BEGIN CERTIFICATE") == 38 and stamps.count(b"BEGIN CERTIFICATE") == 26
    for name in ("source.json", "signers.pem", "time_stamps.pem"):
        (tmp_path / name).write_bytes((TRUST_DIR / name).read_bytes())
    assert trust_lists(tmp_path)[0] == signers
    with (tmp_path / "signers.pem").open("ab") as fh:
        fh.write(b"\n")
    assert trust_lists(tmp_path) == (b"", b"", "") == trust_lists(tmp_path / "none")


def test_the_tool_never_fetches():
    s = _c2pa_tool.settings("-----BEGIN CERTIFICATE-----", "")
    v = s["verify"]
    assert not v["ocsp_fetch"] and not v["remote_manifest_fetch"] and s["core"]["allowed_network_hosts"] == []
    assert v["verify_trust"] and v["verify_timestamp_trust"]
    assert [a["trust_kind"] for a in s["trust"]["anchors"]] == ["manifest"]
    for store in ({}, {"active_manifest": 1, "manifests": []},
                  {"validation_results": {"activeManifest": [1]}}):
        assert _c2pa_tool.summary(store)["failure"] == []
    assert _c2pa_tool.main(["osint-c2pa", "../a", "b", "c"]) == 2


async def _run(tmp_path, answer, **res):
    p = tmp_path / "a.jpg"
    p.write_bytes(b"\xff\xd8\xff")
    ctx = FakeContext(Signature)
    ctx.bins["osint-c2pa"] = BinResult(res.get("rc", 0), json.dumps(answer).encode(), b"",
                                       res.get("late", False))
    r = await run_module(Signature, ctx, picture(p))
    assert ctx.bin_calls[0]["network"] is False
    return r


async def test_answers(tmp_path):
    r = await _run(tmp_path, {"found": True, "success": TRUSTED, "failure": [], "issuer": "Example\x07 Press",
                              "tool": "Cam", "time": "2026-01-01T00:00:00+00:00", "claim_version": 1,
                              "older_failure": ["signingCredential.invalid"]})
    a = r.get("image", "a.jpg").attrs["c2pa"]
    assert (a["result"], a["signer"], a["time_confirmed"]) == ("valid", "Example Press", False)
    assert [x.code for x in r.logs] == ["c2pa_valid", "c2pa_time", "c2pa_older"]
    assert "not that the scene is true" in r.logs[0].message and a["list_date"] in r.logs[0].message
    r = await _run(tmp_path, {"found": False, "remote": "manifests.example.org"})
    assert r.get("image", "a.jpg").attrs["c2pa"] == {"result": "none", "remote": "manifests.example.org"}
    r = await _run(tmp_path, {"found": None, "error": "NotSupported: x"})
    assert [x.code for x in r.logs] == ["c2pa_unsupported"] and not r.entities
    r = await _run(tmp_path, {"found": None, "error": "Other: prerelease content detected"})
    assert [x.code for x in r.logs] == ["c2pa_draft"] and not r.entities
    with pytest.raises(ModuleError, match="damaged"):
        await _run(tmp_path, {"found": None, "error": "Verify: unexpected end of file"})
    for kw in ({"rc": 1}, {"rc": -11}, {"late": True}):
        with pytest.raises(ModuleError):
            await _run(tmp_path, {}, **kw)


async def test_no_list_means_unknown(tmp_path, monkeypatch):
    monkeypatch.setattr(signature, "TRUST_DIR", tmp_path)
    monkeypatch.setattr(signature, "trust_lists", lambda: trust_lists(tmp_path))
    r = await _run(tmp_path, {"found": True, "success": GOOD, "failure": [UNTRUSTED]})
    assert r.get("image", "a.jpg").attrs["c2pa"]["reason"] == "no_list"
    assert [x.code for x in r.logs] == ["list_missing", "c2pa_unknown_signer"]


async def test_real_files(tmp_path, monkeypatch):
    need("osint-c2pa")

    async def result(path: Path) -> dict:
        r = await run_module(Signature, RealContext(Signature), picture(path))
        return r.get("image", path.name).attrs["c2pa"]

    signed = FIXTURES / "c2pa_signed.jpg"
    a = await result(signed)
    assert (a["result"], a["reason"], a["signer"]) == ("unknown_signer", "not_listed", "Example Press")
    assert (await result(FIXTURES / "c2pa_altered.jpg"))["result"] == "altered"
    assert await result(FIXTURES / "c2pa_remote.jpg") == {"result": "none", "remote": "manifests.example.org"}
    assert (await result(FIXTURES / "codes.png"))["result"] == "none"
    wrong = tmp_path / "signed.png"
    wrong.write_bytes(signed.read_bytes())
    assert (await result(wrong))["result"] == "unknown_signer"
    cut = tmp_path / "cut.jpg"
    cut.write_bytes(signed.read_bytes()[:-3000])
    assert (await result(cut))["result"] == "altered"
    broken = bytearray(signed.read_bytes())
    broken[broken.find(b"jumb") - 2] ^= 0xFF
    (tmp_path / "broken.jpg").write_bytes(broken)
    with pytest.raises(ModuleError, match="damaged"):
        await result(tmp_path / "broken.jpg")
    # the same file with its issuer on the list
    root = (FIXTURES / "c2pa_test_root.pem").read_bytes()
    monkeypatch.setattr(signature, "trust_lists", lambda: (root, b"", "2026-12-25"))
    a = await result(signed)
    assert (a["result"], a["signer"], a["tool"]) == ("valid", "Example Press", "Example Camera App 2.1")
    assert (await result(FIXTURES / "c2pa_altered.jpg"))["result"] == "altered"


def test_fixture_key_is_not_in_the_repository():
    for f in FIXTURES.iterdir():
        assert b"PRIVATE KEY" not in f.read_bytes()
    assert (FIXTURES / "c2pa_test_root.pem").read_bytes().split()[2] not in trust_lists()[0]
