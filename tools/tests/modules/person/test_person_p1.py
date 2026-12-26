"""Offline tests for the v0.2.0 person modules: phone, crypto address, keyword links, gitxray,
and maigret 0.6.7 console output.

Fixtures in ``person/fixtures/`` are recorded with the tools' own output code (no network):
* ``maigret_0.6.7_*.txt`` — maigret 0.6.7 (wheel sha256 70ab6801…) ``notify.QueryNotifyPrint``
  and banners, stdout a pipe (as in the sandbox), ``--no-color`` and colour variants.
* ``gitxray_1.0.20_json_stdout.txt`` — gitxray 1.0.20-0kali1 banner + ``gx_output.Output``
  JSON report (``-outformat json``, no ``-out``).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FakeContext, resp, run_module

from osint_os.core.detect import detect
from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules import REGISTRY
from osint_os.modules.person._accounts import parse_found_lines
from osint_os.modules.person.crypto import (
    BtcExplorer,
    CryptoAddress,
    b58decode_check,
    classify,
    eip55,
    keccak256,
    segwit_decode,
)
from osint_os.modules.person.gitxray import GitXray, extract_reports, repo_from_url
from osint_os.modules.person.keyword import KeywordLinks
from osint_os.modules.person.phone import CALLING_CODES, NON_GEOGRAPHIC, PhoneNumber, analyse
from osint_os.modules.person.username_tools import Maigret

FX = Path(__file__).parent / "fixtures"


def fx(name: str) -> bytes:
    return (FX / name).read_bytes()


def test_registered():
    for name in (
        "person.phone",
        "person.crypto_address",
        "person.btc_explorer",
        "person.keyword_links",
        "person.gitxray",
    ):
        assert name in REGISTRY
    # every type the detector can produce for these inputs has a person module
    for text, typ in (
        ("+82 10-1234-5678", "phone"),
        ("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "crypto_address"),
    ):
        assert typ in {c["type"] for c in detect(text)}
        assert any(typ in m.input_types for m in REGISTRY.values())
    assert any("keyword" in m.input_types for m in REGISTRY.values())


# ------------------------------------------------------------------ maigret 0.6.7
def test_maigret_067_nocolor_fixture():
    pairs = parse_found_lines(fx("maigret_0.6.7_nocolor.txt").decode())
    assert pairs == [
        ("GitHub", "https://github.com/johndoe"),
        ("Reddit", "https://www.reddit.com/user/johndoe"),
        ("Docker Hub", "https://hub.docker.com/u/johndoe/"),  # "[++]" keyword-match line
    ]  # banner, donate line, db line, "[?]" similar hit and the ids tree are ignored


def test_maigret_067_color_fixture_same_result():
    assert parse_found_lines(fx("maigret_0.6.7_color.txt").decode()) == parse_found_lines(
        fx("maigret_0.6.7_nocolor.txt").decode()
    )


def test_found_regex_rejects_other_bracket_markers():
    text = "[+++] A: https://a.example/x\n[-] B: https://b.example/x\n[?] C: https://c.example/x\n"
    assert parse_found_lines(text) == []


async def test_maigret_module_067_output():
    ctx = FakeContext(Maigret)
    ctx.bins["maigret"] = BinResult(0, fx("maigret_0.6.7_nocolor.txt"), b"")
    r = await run_module(Maigret, ctx, Entity("username", "johndoe"))
    assert "https://hub.docker.com/u/johndoe/" in r.values("account")
    assert "https://similar.example/johndoe" not in r.values("account")
    assert "https://www.patreon.com/soxoj" not in r.values("account")
    argv = ctx.bin_calls[0]["argv"]
    # every flag we pass exists in maigret 0.6.7's argparse (maigret.py)
    for flag in (
        "--no-color",
        "--no-progressbar",
        "--no-recursion",
        "--no-extracting",
        "--no-autoupdate",
        "--top-sites",
        "--timeout",
        "--retries",
    ):
        assert flag in argv


# ------------------------------------------------------------------ phone
@pytest.mark.parametrize(
    ("value", "cc", "countries", "valid"),
    [
        ("+821012345678", "82", ["KR"], True),
        ("+12025550143", "1", ["US"], True),
        ("+14165550143", "1", ["CA"], True),
        ("+18765550143", "1", ["JM"], True),
        ("+12021550143", "1", ["US"], False),  # exchange starts with 1
        ("+79161234567", "7", ["RU"], True),
        ("+77011234567", "7", ["KZ"], True),
        ("+442079460000", "44", ["GB", "GG", "IM", "JE"], True),
        ("+4930123456", "49", ["DE"], True),
        ("+35312345678", "353", ["IE"], True),
        ("+3311234", "33", ["FR"], False),  # too short for France
        ("+80012345678", "800", [], True),
    ],
)
def test_phone_analyse(value, cc, countries, valid):
    info = analyse(value)
    assert info["calling_code"] == cc and info["countries"] == countries and info["valid"] is valid
    assert info["e164"] == value


def test_phone_unassigned_and_formats():
    assert analyse("+2101234567")["valid"] is False  # +210 unassigned
    assert analyse("+9991234567")["reason"].startswith("unassigned")
    info = analyse("00491701234567")
    assert info["e164"] == "+491701234567" and "00" in info["input_format"]
    info = analyse("01012345678")
    assert info["valid"] is False and "calling code" in info["reason"]
    info = analyse("01012345678", "82")
    assert info["e164"] == "+821012345678" and info["countries"] == ["KR"]
    assert analyse("0612345678", "39")["e164"] == "+390612345678"  # Italian leading 0 kept
    assert analyse("+12345678901234567")["plausible_length"] is False  # > 15 digits


def test_calling_code_table_prefix_free():
    codes = list(CALLING_CODES) + list(NON_GEOGRAPHIC)
    assert len(codes) == len(set(codes))
    for a in codes:
        for b in codes:
            assert a == b or not b.startswith(a), (a, b)


async def test_phone_module():
    ctx = FakeContext(PhoneNumber)
    r = await run_module(PhoneNumber, ctx, Entity("phone", "+82 10-1234-5678"))
    p = r.get("phone", "+821012345678")
    assert p.attrs["phone"]["countries"] == ["KR"]
    links = p.attrs["search_links"]
    assert set(links) >= {"google", "bing", "duckduckgo"}
    assert "%2B821012345678" in links["google"]
    assert not ctx.http.calls and not ctx.bin_calls  # offline
    assert not r.values("url")  # links are attrs, never pivotable url entities


async def test_phone_module_national_with_default_cc():
    ctx = FakeContext(PhoneNumber, settings={"modules": {"person.phone": {"default_calling_code": "+82"}}})
    r = await run_module(PhoneNumber, ctx, Entity("phone", "010-1234-5678"))
    assert "+821012345678" in r.values("phone")
    assert ("phone:01012345678", "phone:+821012345678") in r.rels("same_as")
    ctx = FakeContext(PhoneNumber, settings={"modules": {"person.phone": {"default_calling_code": "abc"}}})
    r = await run_module(PhoneNumber, ctx, Entity("phone", "010-1234-5678"))
    assert r.get("phone", "01012345678").attrs["phone"]["valid"] is False
    assert r.values("phone") == {"01012345678"}


# ------------------------------------------------------------------ crypto
def test_keccak_and_eip55_vectors():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    assert keccak256(b"a" * 200).hex() != keccak256(b"a" * 201).hex()  # multi-block path
    for a in (  # EIP-55 test vectors
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ):
        assert eip55(a[2:]) == a
        assert classify(a)["valid"] is True and classify(a)["checksum"] == "valid EIP-55"
    bad = classify("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD")
    assert bad["valid"] is False and "INVALID" in bad["checksum"]
    low = classify("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed")
    assert low["valid"] is True and low["canonical"] == "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"


def test_segwit_vectors():
    ok = {  # BIP-173 / BIP-350 valid vectors
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4": "p2wpkh",
        "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3": "p2wsh",
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0": "p2tr",
        "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs": "witness_v2",  # BIP-350 bech32m v2
    }
    for a, kind in ok.items():
        d = segwit_decode(a)
        assert d is not None and d["type"] == kind
    for a in (
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",  # bad checksum
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",  # v1 with bech32 checksum
        "bc1zw508d6qejxtdg4y5r3zarvaryvg6wzqyq",  # v2 program, tampered checksum
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7Kv8f3t4",  # mixed case
        "bc1" + "q" * 100,
        "",
    ):
        assert segwit_decode(a) is None, a


def test_base58_vectors():
    assert classify("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")["type"] == "p2pkh"
    assert classify("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")["type"] == "p2sh"
    assert classify("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3")["valid"] is False  # checksum
    assert classify("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN0")["valid"] is False  # '0' not in alphabet
    assert classify("not an address at all")["valid"] is False
    assert b58decode_check("1" * 49) is None
    assert classify("LVg2kJoFNg45Nbpy53h7Fe1wKyeXVRhMH9")["chain"] == "litecoin"
    assert classify("TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW")["chain"] == "tron"


async def test_crypto_address_module_offline():
    ctx = FakeContext(CryptoAddress)
    r = await run_module(
        CryptoAddress, ctx, Entity("crypto_address", "0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359")
    )
    e = r.entities[0]
    assert e.attrs["crypto"]["chain"] == "ethereum/evm"
    assert e.attrs["explorer_links"]["etherscan"].endswith("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359")
    assert not ctx.http.calls
    r = await run_module(
        CryptoAddress,
        FakeContext(CryptoAddress),
        Entity("crypto_address", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3"),
    )
    assert r.entities[0].attrs["crypto"]["valid"] is False and r.entities[0].attrs["explorer_links"] == {}


ESPLORA = {
    "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
    "chain_stats": {"funded_txo_count": 3, "funded_txo_sum": 150000000, "spent_txo_count": 1,
                    "spent_txo_sum": 50000000, "tx_count": 4},
    "mempool_stats": {"funded_txo_count": 0, "funded_txo_sum": 0, "spent_txo_count": 0,
                      "spent_txo_sum": 0, "tx_count": 0},
}  # fmt: skip
ADDR = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"


async def test_btc_explorer():
    ctx = FakeContext(BtcExplorer)
    ctx.http.add(f"https://mempool.space/api/address/{ADDR}", resp(ESPLORA))
    r = await run_module(BtcExplorer, ctx, Entity("crypto_address", ADDR))
    s = r.get("crypto_address", ADDR).attrs["btc_explorer"]
    assert s["balance_sat"] == 100000000 and s["balance_btc"] == "1.00000000" and s["tx_count"] == 4
    assert s["source"] == "mempool.space" and s["evidence"] in ctx.evidence


async def test_btc_explorer_fallback_mismatch_and_skips():
    ctx = FakeContext(BtcExplorer)
    ctx.http.add(f"https://mempool.space/api/address/{ADDR}", resp("busy", status=429))
    ctx.http.add(f"https://blockstream.info/api/address/{ADDR}", resp(ESPLORA))
    r = await run_module(BtcExplorer, ctx, Entity("crypto_address", ADDR))
    assert r.get("crypto_address", ADDR).attrs["btc_explorer"]["source"] == "blockstream.info"

    ctx = FakeContext(BtcExplorer)
    ctx.http.add(
        f"https://mempool.space/api/address/{ADDR}",
        resp({**ESPLORA, "address": "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"}),
    )
    with pytest.raises(ModuleError, match="different address"):
        await run_module(BtcExplorer, ctx, Entity("crypto_address", ADDR))

    ctx = FakeContext(BtcExplorer)
    ctx.http.add(f"https://mempool.space/api/address/{ADDR}", resp("x", status=500))
    ctx.http.add(f"https://blockstream.info/api/address/{ADDR}", resp("x", status=503))
    with pytest.raises(ModuleError, match="503"):
        await run_module(BtcExplorer, ctx, Entity("crypto_address", ADDR))

    hostile = {**ESPLORA, "chain_stats": {"funded_txo_sum": True, "spent_txo_sum": "1", "tx_count": -5}}
    ctx = FakeContext(BtcExplorer)
    ctx.http.add(f"https://mempool.space/api/address/{ADDR}", resp(hostile))
    ctx.http.add(f"https://blockstream.info/api/address/{ADDR}", resp(hostile))
    with pytest.raises(ModuleError, match="no balance in the form"):       # never stored as an empty balance
        await run_module(BtcExplorer, ctx, Entity("crypto_address", ADDR))

    for value in (
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3",
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
    ):
        ctx = FakeContext(BtcExplorer)
        r = await run_module(BtcExplorer, ctx, Entity("crypto_address", value))
        assert not ctx.http.calls and "btc_explorer" not in r.entities[0].attrs


# ------------------------------------------------------------------ keyword
async def test_keyword_links():
    ctx = FakeContext(KeywordLinks)
    r = await run_module(KeywordLinks, ctx, Entity("keyword", 'acme "corp" leak'))
    k = r.entities[0]
    assert k.attrs["search_links"]["google"] == "https://www.google.com/search?q=%22acme++corp++leak%22"
    assert "wikipedia" in k.attrs["public_search_links"]
    assert not ctx.http.calls and not r.values("url")
    for t in k.attrs.get("catalog_tools", []):
        assert t["url"].startswith(("https://", "http://"))
    ctx = FakeContext(KeywordLinks, settings={"modules": {"person.keyword_links": {"catalog_limit": 0}}})
    r = await run_module(KeywordLinks, ctx, Entity("keyword", "x" * 3000))
    assert "catalog_tools" not in r.entities[0].attrs
    assert len(r.entities[0].attrs["search_links"]["bing"]) < 2000


# ------------------------------------------------------------------ gitxray
def test_repo_from_url():
    assert repo_from_url("https://github.com/octo-org/demo") == ("octo-org", "demo")
    assert repo_from_url("https://www.github.com/octo-org/demo.git/") == ("octo-org", "demo")
    for bad in (
        "https://github.com/octo-org",
        "https://github.com/octo-org/demo/issues",
        "https://gitlab.com/a/b",
        "https://github.com/-evil/x",
        "https://github.com/a/..",
        "https://github.com/a/b?x=1",
        "https://evilgithub.com/a/b",
    ):
        assert repo_from_url(bad) is None, bad


def test_gitxray_extract_reports():
    reps = extract_reports(fx("gitxray_1.0.20_json_stdout.txt").decode())
    assert len(reps) == 1 and reps[0]["repositories"][0]["name"] == "octo-org/demo"
    assert extract_reports("banner\n{ not json") == []


def _gitxray_ctx(**kw) -> FakeContext:
    ctx = FakeContext(GitXray, **kw)
    ctx.bins["gitxray"] = BinResult(0, fx("gitxray_1.0.20_json_stdout.txt"), b"")
    return ctx


async def test_gitxray_default_redacts_commit_emails():
    ctx = _gitxray_ctx()
    entity = Entity("url", "https://github.com/octo-org/demo")
    r = await run_module(GitXray, ctx, entity)
    argv = ctx.bin_calls[0]["argv"]
    assert argv == [
        "gitxray",
        "--shush",
        "-outformat",
        "json",
        "--repository=https://github.com/octo-org/demo",
    ]
    assert r.values("account") == {"https://github.com/alice-dev", "https://github.com/b0b"}
    assert r.values("email") == {"alice@example.org"}  # profile only; noreply/commit/co-author dropped
    assert ("email:alice@example.org", "account:https://github.com/alice-dev") in r.rels("has_account")
    assert (entity.id, "account:https://github.com/alice-dev") in r.rels("mentions")
    blob = b"".join(ctx.evidence.values()).decode()
    assert (
        "alice.work@example.net" not in blob
        and "bob@example.com" not in blob
        and "anon@example.com" not in blob
    )
    assert "alice@example.org" in blob and json.loads(blob)["emails_redacted"] is True
    attrs = json.dumps([e.attrs for e in r.entities])
    assert "alice.work@example.net" not in attrs


async def test_gitxray_opt_in_commit_emails():
    ctx = _gitxray_ctx(settings={"modules": {"person.gitxray": {"include_commit_emails": True}}})
    r = await run_module(GitXray, ctx, Entity("url", "https://github.com/octo-org/demo"))
    assert r.values("email") == {
        "alice@example.org",
        "alice.work@example.net",
        "bob@example.com",
        "anon@example.com",
    }
    assert ("email:alice.work@example.net", "account:https://github.com/alice-dev") in r.rels("has_account")
    assert ("account:https://github.com/alice-dev", "email:bob@example.com") in r.rels("mentions")


async def test_gitxray_skips_and_failures():
    ctx = _gitxray_ctx()
    r = await run_module(GitXray, ctx, Entity("url", "https://example.com/a/b"))
    assert not ctx.bin_calls and r.logs and r.logs[0].code == "not_a_name_there"
    ctx = FakeContext(GitXray)
    ctx.bins["gitxray"] = BinResult(0, b"banner only\nRate limit reached, sleeping\n", b"", timed_out=True)
    with pytest.raises(ModuleError, match="rate limit"):
        await run_module(GitXray, ctx, Entity("url", "https://github.com/octo-org/demo"))
    ctx = FakeContext(GitXray)
    ctx.bins["gitxray"] = BinResult(1, b"", b"Traceback: boom")
    with pytest.raises(ModuleError, match="exit 1.*boom"):
        await run_module(GitXray, ctx, Entity("url", "https://github.com/octo-org/demo"))
