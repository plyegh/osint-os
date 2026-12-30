from __future__ import annotations

import time

import pytest

from osint_os.core.detect import detect, mask_all, mask_sensitive, sensitive_kind, typed_value
from osint_os.core.entities import InvalidEntity


@pytest.mark.parametrize("text,type_,value", [
    ("https://Example.com/a#frag", "url", "https://example.com/a"),
    ("John.Doe@Example.COM", "email", "john.doe@example.com"),
    ("8.8.8.8", "ip", "8.8.8.8"),
    ("2001:db8::1", "ip", "2001:db8::1"),
    ("10.0.0.0/8", "netblock", "10.0.0.0/8"),
    ("1.1.1.1/32", "netblock", "1.1.1.1/32"),
    ("as15169", "asn", "AS15169"),
    ("Example.COM.", "domain", "example.com"),
    ("sub.example.co.uk", "domain", "sub.example.co.uk"),
    ("example.co", "domain", "example.co"),
    ("한글.한국", "domain", "xn--bj0bj06e.xn--3e0b707e"),
    ("d41d8cd98f00b204e9800998ecf8427e", "hash", "d41d8cd98f00b204e9800998ecf8427e"),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "hash",
     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    # phones: any writing, Korean numbers included
    ("+1 (555) 123-4567", "phone", "+15551234567"),
    ("+1 (555) 010-9999 ext. 12", "phone", "+15550109999"),
    ("010-1234-5678", "phone", "01012345678"),
    ("010.1234.5678", "phone", "01012345678"),
    ("０１０－１２３４－５６７８", "phone", "01012345678"),
    ("016-123-4567", "phone", "0161234567"),
    ("02-123-4567", "phone", "021234567"),
    ("1588-1234", "phone", "15881234"),
    ("1660-0000", "phone", "16600000"),
    ("070-0000-0000", "phone", "07000000000"),
    ("080-000-0000", "phone", "0800000000"),
    ("02)000-0000", "phone", "020000000"),
    ("0503-0000-0000", "phone", "050300000000"),
    ("0000-0000", "phone", "00000000"),                     # not +000000: person.phone says it is none
    ("000-0000-0000", "phone", "00000000000"),
    ("+82 10-1234-5678", "phone", "+821012345678"),
    ("+82(0)10-1234-5678", "phone", "+821012345678"),
    ("0082-10-1234-5678", "phone", "+821012345678"),
    ("tel:+821012345678", "phone", "+821012345678"),
    # numbers that are not phones
    ("2023-06-01", "keyword", "2023-06-01"),
    ("20230601", "keyword", "20230601"),
    ("2023. 6. 1", "keyword", "2023. 6. 1"),
    ("01/06/2023", "keyword", "01/06/2023"),
    ("490154203237518", "keyword", "490154203237518"),
    ("1703318400000", "keyword", "1703318400000"),
    ("112", "keyword", "112"),
    ("123-45-67890", "keyword", "123-45-67890"),
    ("124-81-00998", "organization", "124-81-00998"),
    ("124 81 00998", "organization", "124-81-00998"),
    ("124-81-00999", "keyword", "124-81-00999"),            # wrong check digit
    ("000-00-00000", "keyword", "000-00-00000"),            # right check digit, but no tax office
    ("110111-0006246", "organization", "110111-0006246"),
    # places
    ("48.8584, 2.2945", "geo", "48.858400,2.294500"),
    ("37.5665 126.9780", "geo", "37.566500,126.978000"),
    ("+37.5665,+126.9780", "geo", "37.566500,126.978000"),
    ("geo:37.5665,126.9780;u=35", "geo", "37.566500,126.978000"),
    ("N37.5665 E126.9780", "geo", "37.566500,126.978000"),
    ("33.8688S, 151.2093E", "geo", "-33.868800,151.209300"),
    ("37°33'59.4\"N 126°58'40.8\"E", "geo", "37.566500,126.978000"),
    ("37 33 59 N, 126 58 41 E", "geo", "37.566389,126.978056"),
    ("40° 26′ 46″ N 79° 58′ 56″ W", "geo", "40.446111,-79.982222"),
    ("8FVC9G8F+6X", "geo", "47.365563,8.524938"),
    # crypto
    ("0x52908400098527886E0F7030069857D2E4169EE7", "crypto_address",
     "0x52908400098527886E0F7030069857D2E4169EE7"),
    ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "crypto_address", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
    ("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "crypto_address",
     "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),
    ("BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ", "crypto_address",
     "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),
    ("TJRabPrwbZy45sbavfcjinPJC18kjpRTv8", "crypto_address", "TJRabPrwbZy45sbavfcjinPJC18kjpRTv8"),
    # names
    ("@Some_User", "username", "some_user"),
    ("john.smith", "username", "john.smith"),
    ("john smith", "keyword", "john smith"),
    ("홍길동", "keyword", "홍길동"),
    ("(주)카카오", "organization", "(주)카카오"),
    ("㈜카카오", "organization", "㈜카카오"),
    ("카카오 주식회사", "organization", "카카오 주식회사"),
    ("서울시청", "organization", "서울시청"),
    ("Acme Co., Ltd.", "organization", "Acme Co., Ltd."),
    ("Beispiel GmbH", "organization", "Beispiel GmbH"),
    ("서울12가3456", "keyword", "서울12가3456"),
    ("CVE-2024-3094", "keyword", "CVE-2024-3094"),
    ("G-ABCDE12345", "keyword", "G-ABCDE12345"),
    ("HL7611", "keyword", "HL7611"),                    # a Korean aircraft, not an account
    ("1.2.3.4 5.6.7.8", "keyword", "1.2.3.4 5.6.7.8"),
    # files, versions and word triples are not domains
    ("report.pdf", "keyword", "report.pdf"),
    ("node.js", "keyword", "node.js"),
    ("file.tar.gz", "keyword", "file.tar.gz"),
    ("v1.2.3", "keyword", "v1.2.3"),
    ("filled.count.soap", "keyword", "filled.count.soap"),
    ("///filled.count.soap", "keyword", "///filled.count.soap"),
    ("\u202egpj.exe", "keyword", "gpj.exe"),
    # addresses without a scheme, or made harmless
    ("instagram.com/jack", "url", "https://instagram.com/jack"),
    ("example.com:8443", "url", "https://example.com:8443/"),
    ("http://h.example:80/x", "url", "http://h.example/x"),
    ("http://[2001:db8::1]:443/x", "url", "http://[2001:db8::1]:443/x"),
    ("192.168.0.1:8080", "ip", "192.168.0.1"),
    ("203.0.113.7/admin", "url", "http://203.0.113.7/admin"),
    ("hxxps://evil[.]example[.]com/a", "url", "https://evil.example.com/a"),
    ("evil[.]example[.]com", "domain", "evil.example.com"),
    ("evil(dot)example(dot)com", "domain", "evil.example.com"),
    ("alice[at]example.com", "email", "alice@example.com"),
    ("mailto:alice@example.com?subject=x", "email", "alice@example.com"),
    ("Alice <alice@example.com>", "email", "alice@example.com"),
])
def test_detect_best(text: str, type_: str, value: str) -> None:
    assert detect(text)[0] == {"type": type_, "value": value}


def test_ranked_and_fallbacks() -> None:
    assert [c["type"] for c in detect("example.com")][:2] == ["domain", "username"]
    assert [c["type"] for c in detect("홍길동")] == ["keyword", "person", "organization", "username"]
    assert [c["type"] for c in detect("Samsung Electronics")] == ["keyword", "person", "organization"]
    assert "domain" in [c["type"] for c in detect("shop.brandnewtld")]       # unknown ending: not first
    assert "domain" not in [c["type"] for c in detect("report.pdf")]
    assert [c["type"] for c in detect("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")] == [
        "username", "keyword", "crypto_address"]                               # wrong checksum
    assert detect("") == [] and detect("x" * 5000) == [] and detect("\u202e") == []
    assert all(set(x) == {"type", "value"} for x in detect("8.8.8.8"))


@pytest.mark.parametrize("text,kind", [
    ("900101-1234567", "kr_rrn"), ("홍길동 900101-1234567", "kr_rrn"),
    ("９００１０１－１２３４５６７", "kr_rrn"),
    ("900101 – 1234567", "kr_rrn"), ("010203-3123456", "kr_rrn"),
    ("123-45-6789", "us_ssn"), ("4417 1234 5678 9113", "payment_card"), ("4417123456789113", "payment_card"),
    ("900101.1234567", "kr_rrn"), ("900101_1234567", "kr_rrn"), ("900101 . 1234567", "kr_rrn"),
    ("900101\u20101234567", "kr_rrn"), ("900101\u22121234567", "kr_rrn"), ("900101ㅡ1234567", "kr_rrn"),
    ("9001\u200b01-1234567", "kr_rrn"),
    ("홍길동 9001011234567", "kr_rrn"), ("주민번호는 9001011234567", "kr_rrn"),
    ("id 9001011234568", "kr_rrn"), ("id 9001011234567", ""),           # the check digit decides
    ("card 4111111111111111", "payment_card"), ("4111-1111-1111-1111 exp 12/27", "payment_card"),
    ("카드4111 1111 1111 1111번", "payment_card"), ("card 4111111111111112", ""),
    ("ab4111111111111111cd", ""), ("https://x.example/p/4111111111111111", ""), ("1703318400000", ""),
    ("8801043012345", ""), ("900101-1234567-1", "kr_rrn"),
    ("110111-0006246", ""), ("110111-1234567", ""), ("901301-1234567", ""), ("010-1234-5678", ""),
    ("4417 1234 5678 9114", ""), ("20230601", ""), ("", ""),
])
def test_identity_and_card_numbers_are_flagged(text: str, kind: str) -> None:
    assert sensitive_kind(text) == kind
    cands = detect(text)
    if kind:
        assert len(cands) == 1 and cands[0]["type"] == "keyword" and cands[0]["sensitive"] == kind
    else:
        assert not any("sensitive" in c for c in cands)


def test_mask_sensitive() -> None:
    assert mask_sensitive("홍길동 900101-1234567, 카드 4111-1111-1111-1111 (010-1234-5678)") == (
        "홍길동 900101-*******, 카드 ****-****-****-1111 (010-1234-5678)")
    assert mask_sensitive("㈜가 ９００１０１－１２３４５６７ 끝") == "㈜가 ９００１０１－******* 끝"
    assert mask_sensitive("9001011234568 123-45-6789") == "900101******* ***-**-6789"
    masked = mask_all({"a": ["900101-1234567", 1, None], "900101 1234567": {"b": True}})
    assert masked == {"a": ["900101-*******", 1, None], "900101 *******": {"b": True}}
    assert sensitive_kind(mask_sensitive("900101-1234567 4111111111111111")) == ""
    text = "홍길동 ㈜ 900101-1234567 4111 1111 1111 1111\n" * 20_000        # 1 MB
    start = time.perf_counter()
    assert "1234567" not in mask_sensitive(text) and time.perf_counter() - start < 10


def test_typed_value_uses_the_cleaned_up_form() -> None:
    assert typed_value("email", "Alice <alice@example.com>") == "alice@example.com"
    assert typed_value("phone", "０１０-1234-5678") == "01012345678"
    assert typed_value("organization", "삼성전자") == "삼성전자"
    assert typed_value("url", "example.com") == "https://example.com/"
    assert typed_value("domain", "report.pdf") == "report.pdf"
    with pytest.raises(InvalidEntity):
        typed_value("ip", "삼성전자")


def test_hostile_input_is_fast_and_never_raises() -> None:
    for text in ("1" * 4096, "1 " * 2048, "[" * 4096, "a." * 2048, "<" * 4096, "가 " * 2048, "-" * 4096,
                 "(0)" * 1300, "x" + " " * 4000 + "1", "1'" * 2048, "ext " * 1000 + "1", "http://[bad",
                 "https://x.com:99999/", "\ud800", "foo..com", "9" * 13, "1" + " " * 4094 + "x",
                 "1" + " \u00b0 " * 1300 + "x", "1 2" + "\u3000" * 4000 + "x", "geo:1" + "\t" * 4000 + "x",
                 "0" * 10 + " " * 4000 + "x", "1 " * 45 + "x"):
        start = time.perf_counter()
        detect(text)
        assert time.perf_counter() - start < 0.5, text[:20]


def test_wide_spaces_in_a_position_are_no_obstacle() -> None:
    for text in ("37.5665 ,    126.9780", "37°33'59.4\"N" + " " * 90 + "126°58'40.8\"E"):
        assert (detect(text)[0]["type"], detect(text)[0]["value"]) == ("geo", "37.566500,126.978000")


@pytest.mark.parametrize("text,want", [
    ("icao:71BE10", ("aircraft", "71be10")), ("hex 4ca7b4", ("aircraft", "4ca7b4")),
    ("IMO 9074729", ("vessel", "imo:9074729")), ("mmsi:440123456", ("vessel", "440123456")),
])
def test_transport_needs_a_prefix(text, want) -> None:
    c = detect(text)[0]
    assert (c["type"], c["value"]) == want


@pytest.mark.parametrize("text", ["71be10", "440123456", "9074729", "imo:9074728", "mmsi:12345678", "facade"])
def test_bare_numbers_are_no_aircraft_or_vessel(text) -> None:
    assert not {c["type"] for c in detect(text)} & {"aircraft", "vessel"}


def test_seven_digits_are_a_ship_only_when_the_type_says_so() -> None:
    assert typed_value("vessel", "9074729") == typed_value("vessel", "IMO 9074729") == "imo:9074729"
    with pytest.raises(InvalidEntity):
        typed_value("vessel", "9074728")                    # wrong check digit
    assert "vessel" not in [c["type"] for c in detect("9074729")]
