from __future__ import annotations

import pytest

from osint_os.core.detect import detect


@pytest.mark.parametrize("text,type_,value", [
    ("https://Example.com/a#frag", "url", "https://example.com/a"),
    ("John.Doe@Example.COM", "email", "john.doe@example.com"),
    ("8.8.8.8", "ip", "8.8.8.8"),
    ("2001:db8::1", "ip", "2001:db8::1"),
    ("10.0.0.0/8", "netblock", "10.0.0.0/8"),
    ("as15169", "asn", "AS15169"),
    ("Example.COM.", "domain", "example.com"),
    ("sub.example.co.uk", "domain", "sub.example.co.uk"),
    ("+1 (555) 123-4567", "phone", "+15551234567"),
    ("d41d8cd98f00b204e9800998ecf8427e", "hash", "d41d8cd98f00b204e9800998ecf8427e"),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "hash",
     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("48.8584, 2.2945", "geo", "48.858400,2.294500"),
    ("0x52908400098527886E0F7030069857D2E4169EE7", "crypto_address",
     "0x52908400098527886E0F7030069857D2E4169EE7"),
    ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "crypto_address", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
    ("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "crypto_address",
     "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),
    ("@Some_User", "username", "some_user"),
    ("john smith", "keyword", "john smith"),
])
def test_detect_best(text: str, type_: str, value: str) -> None:
    best = detect(text)[0]
    assert best == {"type": type_, "value": value}


def test_ranked_and_fallbacks() -> None:
    c = detect("example.com")
    assert [x["type"] for x in c][:2] == ["domain", "username"]
    assert detect("") == [] and detect("x" * 5000) == []
    assert all(set(x) == {"type", "value"} for x in detect("8.8.8.8"))
