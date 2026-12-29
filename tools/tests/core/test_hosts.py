"""Rough answers about names and addresses (core/hosts.py) and the Korean business number."""
from __future__ import annotations

import pytest

from osint_os.core.hosts import role_mailbox, shared_address, site_of, snapshot_of, unrelated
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
