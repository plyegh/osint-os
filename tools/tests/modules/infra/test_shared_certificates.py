"""Offline tests: other sites on a certificate are named, and the names agree with their number."""

from __future__ import annotations

from conftest import FakeContext, resp, run_module
from test_infra_p1_modules import LEAF_PEM, LEAF_SHA256

from osint_os.core.entities import Entity
from osint_os.modules.infra.certspotter import CertSpotter
from osint_os.modules.infra.crtsh import CrtSh
from osint_os.modules.infra.crtsh_cert import CrtShCertificate

SHOP = Entity("domain", "shop-sale.example")
CS = ("https://api.certspotter.com/v1/issuances?domain=shop-sale.example&include_subdomains=true"
      "&expand=dns_names&expand=issuer")
SHA = "a" * 64


async def spotted(*certs):
    ctx = FakeContext(CertSpotter)
    rows = [{"id": str(i), "cert_sha256": f"{i:064x}", "dns_names": x} for i, x in enumerate(certs, 1)]
    ctx.http.add(CS, resp(rows))
    ctx.http.add(f"{CS}&after={len(rows)}", resp([]))
    return await run_module(CertSpotter, ctx, SHOP)


def notes(r):
    return [x.message for x in r.logs if x.code == "shared_certificate"]


async def test_few_other_sites_suggest_one_operator():
    r = await spotted(["shop-sale.example", "*.shop-sale.example", "pots.co.kr", "www.pots.co.kr",
                       "cups.example"])
    assert r.get("domain", SHOP.value).attrs["certspotter"] == {
        "other_sites": ["cups.example", "pots.co.kr"], "other_site_count": 2, "fewest_on_one": 2}
    [note] = notes(r)
    assert "2 other sites: cups.example, pots.co.kr" in note and "one operator" in note and "no proof" in note
    assert r.values("domain") == {"shop-sale.example"}      # strangers do not become items of the case
    cert = r.get("certificate", f"sha256:{1:064x}").attrs
    assert cert["names"] == ["*.shop-sale.example", "cups.example", "pots.co.kr", "shop-sale.example",
                             "www.pots.co.kr"]
    assert cert["san_dns_count"] == len(cert["names"]) and cert["site_count"] == 3


async def test_many_other_sites_suggest_a_hosting_company():
    r = await spotted(["shop-sale.example", *(f"customer{i:02}.example" for i in range(40))])
    found = r.get("domain", SHOP.value).attrs["certspotter"]
    assert found["other_site_count"] == 40 and len(found["other_sites"]) == 10
    [note] = notes(r)
    assert "and 30 more" in note and "hosting company or CDN, not one operator" in note


async def test_the_certificate_with_the_fewest_comes_first():
    r = await spotted(["shop-sale.example", *(f"a{i:02}.example" for i in range(40))],
                      ["shop-sale.example", "zz.example"])
    found = r.get("domain", SHOP.value).attrs["certspotter"]
    assert found["other_sites"][0] == "zz.example" and found["fewest_on_one"] == 1


async def test_no_other_site_no_word():
    r = await spotted(["shop-sale.example", "www.shop-sale.example"])
    assert not notes(r) and "certspotter" not in r.get("domain", SHOP.value).attrs


async def test_crtsh_names_the_site_a_certificate_was_made_for():
    ctx = FakeContext(CrtSh)
    ctx.http.add("https://crt.sh/", resp([{"id": 7, "common_name": "cups.example",
                                           "name_value": "shop-sale.example\n*.shop-sale.example"}]),
                 params={"q": "%.shop-sale.example", "output": "json", "deduplicate": "Y"})
    r = await run_module(CrtSh, ctx, SHOP)
    assert [e.attrs["crtsh"] for e in r.entities if e.id == SHOP.id and "crtsh" in e.attrs] == [
        {"other_sites": ["cups.example"]}]
    [note] = notes(r)
    assert "cups.example" in note and "infra.crtsh_cert reads all names" in note
    assert r.get("certificate", "crt.sh:7").attrs["names"] == ["*.shop-sale.example", "cups.example",
                                                               "shop-sale.example"]
    assert r.rels("issued_for") == {("certificate:crt.sh:7", SHOP.id)} and r.values("domain") == {SHOP.value}


async def test_crtsh_cert_has_all_names():
    ctx = FakeContext(CrtShCertificate)
    ctx.http.add("https://crt.sh/", resp(LEAF_PEM), params={"d": LEAF_SHA256})
    r = await run_module(CrtShCertificate, ctx, Entity("certificate", f"sha256:{LEAF_SHA256}"))
    cert = r.get("certificate", f"sha256:{LEAF_SHA256}").attrs
    assert cert["names"] == ["*.example.com", "evil..bad", "example.com", "www.example.com"]
    assert cert["san_dns_count"] == 4 and cert["site_count"] == 1
