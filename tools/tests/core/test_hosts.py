"""Rough answers about names and addresses (core/hosts.py) and the Korean business number."""
from __future__ import annotations

import pytest

from osint_os.core.hosts import (
    link_on,
    maybe_role_mailbox,
    provider_name,
    role_mailbox,
    shared_address,
    site_of,
    snapshot_of,
    unrelated,
)
from osint_os.core.kr_numbers import business_number


@pytest.mark.parametrize(("host", "site"), [
    ("www.shop.example", "shop.example"), ("a.shop.co.kr", "shop.co.kr"), ("shop.co.kr", "shop.co.kr"),
    ("a.b.seoul.kr", "b.seoul.kr"), ("kim.github.io", "kim.github.io"), ("*.shop.com", "shop.com"),
    ("example", "example"), ("co.kr", "co.kr")])
def test_site_of(host, site) -> None:
    assert site_of(host) == site


def test_unrelated() -> None:
    assert unrelated(["www.a.com", "b.net"]) == ["a.com", "b.net"]
    assert unrelated(["a.com", "x.a.co.kr"]) == [] == unrelated([]) == unrelated(["a.com"])
    assert unrelated(["kim.tistory.com", "lee.tistory.com"]) == ["kim.tistory.com", "lee.tistory.com"]


def test_addresses_and_mailboxes() -> None:
    assert shared_address("104.16.3.4") and shared_address("2606:4700::1")
    assert not shared_address("93.184.216.34") and not shared_address("x")
    assert all(map(role_mailbox, ("abuse@a.example", "Hostmaster@a.example", "dns-admin@a.example",
                                  "dmarc_rua@a.example", "abuse+x@a.example")))
    assert not any(map(role_mailbox, ("help@a.example", "nocturne@a.example", "info@a.example",
                                      "dnsk@a.example")))


def test_snapshot_of() -> None:
    assert snapshot_of("https://web.archive.org/web/20160101/http://a.example:80/x") == (
        "http://a.example/x", "20160101")
    assert snapshot_of("https://web.archive.org/web/20160101id_/https://a.example/") == (
        "https://a.example/", "20160101")
    assert snapshot_of("https://web.archive.org/about") is None is snapshot_of("https://a.example/web/2016/x")


@pytest.mark.parametrize(("text", "want"), [
    ("124-81-00998", "124-81-00998"), (" 1248100998 ", "124-81-00998"), ("124 81 00998", "124-81-00998"),
    ("124-81-00997", None), ("000-00-00000", None), ("124-8100998", None), ("124-81-00998 x", None),
    ("１２４-81-00998", None), ("", None)])
def test_business_number(text, want) -> None:
    assert business_number(text) == want


def test_a_mailbox_of_a_person_is_no_role() -> None:
    assert all(map(role_mailbox, ("noc@a.example", "ripe@a.example", "postmaster.eu@a.example",
                                  "dmarc-reports@a.example", "mailauth-reports@a.example")))
    for m in ("noc.kim@a.example", "spam.lee@a.example", "dns.park@a.example", "ruf.mueller@a.example",
              "lir@gmail.com", "noc@naver.com", "abuse.kim@nate.com", "hostmaster@gmail.com"):
        assert not role_mailbox(m) and not maybe_role_mailbox(m), m
    assert maybe_role_mailbox("admin@a.example") and not maybe_role_mailbox("admin@gmail.com")


def test_cloudfront_as_published() -> None:
    for ip in ("2600:9000:1000::1", "2600:9000:5308::1", "13.32.0.1", "120.52.22.97", "3.172.0.1"):
        assert shared_address(ip), ip
    for ip in ("2600:9000:a110::1", "2600:9001::1", "3.176.0.1", "120.52.22.1"):
        assert not shared_address(ip), ip


def test_only_the_provider_itself_is_a_provider() -> None:
    for h in ("sni.cloudflaressl.com", "*.b-cdn.net", "*.github.io", "x.fastly.net", "*.cloudfront.net"):
        assert provider_name(h), h
    for h in ("bunnyshop.com", "fenwix.com", "githubfan.kr", "kim.github.io", "notcloudflare.com"):
        assert not provider_name(h), h


@pytest.mark.parametrize(("href", "want"), [
    ("/about", "https://a.example/about"), ("x?y=1", "https://a.example/shop/x?y=1"),
    ("/web/2016id_/http://b.example/", "http://b.example/"),
    ("https://web.archive.org/web/2016/https://b.example/z", "https://b.example/z"),
    ("//b.example/raw", "https://b.example/raw"), ("/web/index.html", "https://a.example/web/index.html"),
    ("/web/2016*/https://a.example/", ""), ("https://archive.org/donate/", ""), ("/web/", "")])
def test_a_link_on_a_copy_is_the_original_one(href, want) -> None:
    assert link_on("https://web.archive.org/web/20160101/https://a.example/shop/", href) == want


def test_a_link_on_a_page_that_is_no_copy() -> None:
    assert link_on("https://a.example/x/", "y") == "https://a.example/x/y"
    assert link_on("https://a.example/", "https://archive.org/details/z") == "https://archive.org/details/z"
