"""Offline tests for person modules."""

from __future__ import annotations

import hashlib

import pytest
from conftest import FakeContext, fixture_bytes, resp, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules.person._accounts import parse_found_lines
from osint_os.modules.person.email_domain import EmailDomain
from osint_os.modules.person.github import GitHubProfile
from osint_os.modules.person.gravatar import Gravatar, gravatar_hashes
from osint_os.modules.person.pgp import OpenPgpKey, PgpParseError, dearmor, parse_key
from osint_os.modules.person.username_tools import Maigret

# ------------------------------------------------------------------ GitHub
GH_USER = {
    "login": "Octocat",
    "id": 583231,
    "node_id": "MDQ6VXNlcjU4MzIzMQ==",
    "type": "User",
    "avatar_url": "https://avatars.githubusercontent.com/u/583231?v=4",
    "html_url": "https://github.com/octocat",
    "name": "The Octocat",
    "company": "@github",
    "blog": "https://github.blog",
    "location": "San Francisco",
    "email": None,
    "hireable": None,
    "bio": None,
    "twitter_username": "github",
    "public_repos": 8,
    "followers": 9000,
    "following": 9,
    "created_at": "2011-01-25T18:44:36Z",
    "updated_at": "2024-01-22T12:13:45Z",
}


async def test_github_profile():
    ctx = FakeContext(GitHubProfile, secrets={"github_token": "ghp_secret"})
    ctx.http.add("https://api.github.com/users/octocat", resp(GH_USER))
    ctx.http.add("https://api.github.com/users/octocat/social_accounts", resp([]))
    ctx.http.add("https://api.github.com/users/octocat/repos", resp([]),
                 {"sort": "pushed", "per_page": "100"})
    ctx.http.add("https://api.github.com/repos/octocat/octocat/readme", resp({}, status=404))
    r = await run_module(GitHubProfile, ctx, Entity("username", "octocat"))
    acc = r.get("account", "https://github.com/octocat")
    assert acc.attrs["display_name"] == "The Octocat" and acc.attrs["followers"] == 9000
    assert ("username:octocat", "account:https://github.com/octocat") in r.rels("has_account")
    assert "https://github.blog/" in r.values("url")
    assert "github" in r.values("organization")
    assert "https://x.com/github" in r.values("account")
    assert not r.values("email")
    assert all("ghp_secret" not in str(e.attrs) for e in r.entities)


async def test_github_not_found_invalid_and_mismatch():
    ctx = FakeContext(GitHubProfile)
    ctx.http.add("https://api.github.com/users/nobody-here", resp({"message": "Not Found"}, status=404))
    r = await run_module(GitHubProfile, ctx, Entity("username", "nobody-here"))
    assert [x.code for x in r.findings] == ["no_result"] and "no public account" in r.logs[0].message
    ctx = FakeContext(GitHubProfile)
    r = await run_module(GitHubProfile, ctx, Entity("username", "not.valid"))
    assert not r.entities and [x.code for x in r.logs] == ["not_a_name_there"]
    assert not ctx.http.calls
    ctx = FakeContext(GitHubProfile)
    ctx.http.add("https://api.github.com/users/octocat", resp({**GH_USER, "login": "someoneelse"}))
    with pytest.raises(ModuleError, match="mismatch"):
        await run_module(GitHubProfile, ctx, Entity("username", "octocat"))
    ctx = FakeContext(GitHubProfile)
    ctx.http.add(
        "https://api.github.com/users/octocat", resp({"message": "API rate limit exceeded"}, status=403)
    )
    with pytest.raises(ModuleError, match="403"):
        await run_module(GitHubProfile, ctx, Entity("username", "octocat"))


# ------------------------------------------------------------------ Gravatar
def test_gravatar_hash():
    h = gravatar_hashes("  MyEmailAddress@example.com ")
    assert h["md5"] == "0bc83cb571cd1c50ba6f3e8a78ef1346"  # example from Gravatar docs
    assert h["sha256"] == hashlib.sha256(b"myemailaddress@example.com").hexdigest()


async def test_gravatar_profile():
    email = Entity("email", "jane@example.com")
    sha = gravatar_hashes(email.value)["sha256"]
    body = {
        "entry": [
            {
                "id": "123",
                "hash": sha,
                "requestHash": sha,
                "profileUrl": "https://gravatar.com/janedoe",
                "preferredUsername": "janedoe",
                "thumbnailUrl": "https://0.gravatar.com/avatar/x",
                "displayName": "Jane Doe",
                "aboutMe": "<script>alert(1)</script>",
                "currentLocation": "Berlin",
                "accounts": [
                    {
                        "domain": "github.com",
                        "display": "janedoe",
                        "url": "https://github.com/janedoe",
                        "username": "janedoe",
                        "verified": True,
                        "name": "GitHub",
                        "shortname": "github",
                    },
                    {"url": "javascript:alert(1)", "shortname": "evil"},
                    "junk",
                ],
                "urls": [{"value": "https://jane.example.com", "title": "Blog"}, {"value": None}],
            }
        ]
    }
    ctx = FakeContext(Gravatar)
    ctx.http.add(f"https://gravatar.com/{sha}.json", resp(body))
    r = await run_module(Gravatar, ctx, email)
    assert "https://gravatar.com/janedoe" in r.values("account")
    assert "https://github.com/janedoe" in r.values("account")
    assert len([a for a in r.values("account") if "javascript" in a]) == 0
    assert r.get("email", "jane@example.com").attrs["gravatar"]["profile"] is True
    # the clear-text address never appears in a request
    assert all("jane@example.com" not in c[1] for c in ctx.http.calls)


async def test_gravatar_not_found_and_bad_shape():
    email = Entity("email", "nobody@example.com")
    sha = gravatar_hashes(email.value)["sha256"]
    ctx = FakeContext(Gravatar)
    ctx.http.add(f"https://gravatar.com/{sha}.json", resp('"User not found"', status=404))
    r = await run_module(Gravatar, ctx, email)
    assert r.get("email", "nobody@example.com").attrs["gravatar"]["profile"] is False
    ctx = FakeContext(Gravatar)
    ctx.http.add(f"https://gravatar.com/{sha}.json", resp({"entry": "nope"}))
    with pytest.raises(ModuleError):
        await run_module(Gravatar, ctx, email)


# ------------------------------------------------------------------ PGP
FPR = "1581E10CBACB1351E6CE7A6B9D6D978F0847DFE2"  # as reported by gpg for the fixture key


def test_pgp_parser_against_gpg_fixture():
    key = parse_key(dearmor(fixture_bytes("pgp_alice.asc").decode()))
    assert key.fingerprint.upper() == FPR
    assert key.version == 4 and key.algorithm == "EdDSA" and key.subkeys == 1
    assert set(key.uids) == {"Alice Example <alice@example.org>", "alice@work.example.net"}


def test_pgp_parser_hostile_inputs():
    with pytest.raises(PgpParseError):
        dearmor("<html>not a key</html>")
    with pytest.raises(PgpParseError):
        dearmor("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!notbase64!!!\n-----END PGP PUBLIC KEY BLOCK-----")
    for blob in (
        b"",
        b"\x00\x01",
        b"\xc6",
        b"\xc6\xff\xff\xff\xff\x7f",
        b"\x99\x00",
        b"\xcd\x05abc",
        b"\xc6\xe1" + b"x" * 10,
        b"\xc6\x03\x05\x00\x00",
    ):
        with pytest.raises(PgpParseError):
            parse_key(blob)


async def test_pgp_module():
    email = Entity("email", "alice@example.org")
    ctx = FakeContext(OpenPgpKey)
    ctx.http.add(
        "https://keys.openpgp.org/vks/v1/by-email/alice@example.org",
        resp(fixture_bytes("pgp_alice.asc"), headers={"content-type": "application/pgp-keys"}),
    )
    r = await run_module(OpenPgpKey, ctx, email)
    assert r.values("hash") == {FPR.lower()}
    assert r.get("email", "alice@example.org").attrs["pgp"]["fingerprint"] == FPR
    assert "alice@work.example.net" in r.values("email")
    ctx = FakeContext(OpenPgpKey)
    ctx.http.add("https://keys.openpgp.org/vks/v1/by-email/alice@example.org", resp("garbage"))
    with pytest.raises(ModuleError, match="parse"):
        await run_module(OpenPgpKey, ctx, email)
    ctx = FakeContext(OpenPgpKey)
    ctx.http.add(
        "https://keys.openpgp.org/vks/v1/by-email/alice@example.org", resp("No key found", status=404)
    )
    assert [x.code for x in (await run_module(OpenPgpKey, ctx, email)).findings] == ["no_result"]


# ------------------------------------------------------------------ maigret
MAIGRET_OUT = """[*] Checking username johndoe on:
[+] GitHub: https://github.com/johndoe
[+] Reddit: https://www.reddit.com/user/johndoe
[?] SimilarSite: https://similar.example/johndoe
[-] Twitter: Not found!
[+] Evil: javascript:alert(1)
[+] Spoof: https://evil.example/x\x1b]8;;http://bad\x07
\x1b[1;37m[\x1b[32m+\x1b[37m]\x1b[32m Keybase: \x1b[0mhttps://keybase.io/johndoe
[*] Search completed with 3 results
"""


def test_parse_found_lines():
    pairs = parse_found_lines(MAIGRET_OUT)
    assert ("GitHub", "https://github.com/johndoe") in pairs
    assert ("Keybase", "https://keybase.io/johndoe") in pairs
    assert not any(u.startswith("javascript") for _, u in pairs)
    assert not any("evil.example" in u for _, u in pairs)  # control chars -> line rejected
    assert len(parse_found_lines("[+] A: https://a.example/x\n" * 5000)) == 1


async def test_maigret_module():
    ctx = FakeContext(Maigret, settings={"modules": {"person.maigret": {"top_sites": 99999}}})
    ctx.bins["maigret"] = BinResult(0, MAIGRET_OUT.encode(), b"")
    r = await run_module(Maigret, ctx, Entity("username", "johndoe"))
    assert {
        "https://github.com/johndoe",
        "https://www.reddit.com/user/johndoe",
        "https://keybase.io/johndoe",
    } <= r.values("account")
    argv = ctx.bin_calls[0]["argv"]
    assert argv[-2:] == ["--", "johndoe"] and argv[argv.index("--top-sites") + 1] == "3000"
    assert "--no-recursion" in argv and "--no-extracting" in argv


async def test_username_wrapper_refuses_option_like_values():
    ctx = FakeContext(Maigret)
    bad = Entity("username", "x")
    object.__setattr__(bad, "value", "--help")  # bypass normalisation on purpose
    with pytest.raises(ModuleError, match="unsafe"):
        await run_module(Maigret, ctx, bad)
    assert not ctx.bin_calls


# ------------------------------------------------------------------ email_domain
@pytest.fixture(autouse=True)
def _no_pause(monkeypatch):
    monkeypatch.setattr(EmailDomain, "PAUSE", 0.0)


async def test_email_domain():
    ctx = FakeContext(EmailDomain)
    ctx.dns.add("example.com", "MX", ["20 alt.example.com.", "10 mx.example.com.", "bogus"])
    ctx.dns.add("example.com", "TXT", ['"v=spf1 mx -all"'])
    ctx.dns.add("_dmarc.example.com", "TXT", ['"v=DMARC1; p=reject"'])
    r = await run_module(EmailDomain, ctx, Entity("email", "a@example.com"))
    info = r.get("domain", "example.com").attrs["mail"]
    assert info["mx"] == ["mx.example.com", "alt.example.com"]
    assert info["spf"] == {"present": True, "all": "-"} and info["dmarc"]["policy"] == "reject"
    assert info["disposable"] is False and info["accepts_mail"] is True
    assert ("domain:example.com", "email:a@example.com") in r.rels("has_email")


async def test_email_domain_disposable_and_null_mx():
    ctx = FakeContext(EmailDomain)
    r = await run_module(EmailDomain, ctx, Entity("email", "x@sub.mailinator.com"))
    assert r.get("email", "x@sub.mailinator.com").attrs["disposable"] is True
    ctx = FakeContext(EmailDomain)
    ctx.dns.add("nomail.example", "MX", ["0 ."])
    r = await run_module(EmailDomain, ctx, Entity("email", "x@nomail.example"))
    info = r.get("domain", "nomail.example").attrs["mail"]
    assert info["null_mx"] is True and info["accepts_mail"] is False
    r = await run_module(EmailDomain, FakeContext(EmailDomain), Entity("email", "x@gmail.com"))
    assert r.get("email", "x@gmail.com").attrs["email_domain"] == {"disposable": False, "freemail": True}


async def test_email_domain_believes_nothing_only_after_asking_again():
    ctx = FakeContext(EmailDomain)
    r = await run_module(EmailDomain, ctx, Entity("email", "a@example.com"))
    assert [x.code for x in r.logs] == ["no_result"] and ctx.dns.calls.count(("example.com", "MX")) == 2
    assert not r.relations and [e.type for e in r.entities] == ["email"]     # no fact that nobody stated

    ctx, asked = FakeContext(EmailDomain), []                       # the first round is empty, the second not

    async def resolve(name, rdtype):
        asked.append((name, rdtype))
        return ["10 mx.example.com."] if asked.count(("example.com", "MX")) == 2 and rdtype == "MX" else []
    ctx.dns.resolve = resolve
    r = await run_module(EmailDomain, ctx, Entity("email", "a@example.com"))
    info = r.get("domain", "example.com").attrs["mail"]
    assert info["mx"] == ["mx.example.com"] and info["dmarc"]["present"] is False and not r.logs


async def test_email_domain_tells_nothing_from_not_known():
    ctx = FakeContext(EmailDomain)
    ctx.dns.fail("example.com", "TXT")          # the others: empty
    r = await run_module(EmailDomain, ctx, Entity("email", "a@example.com"))
    assert [x.code for x in r.logs] == ["partial"]
    info = r.get("email", "a@example.com").attrs["email_domain"]
    assert info == {"disposable": False, "freemail": False, "lookups_failed": ["TXT example.com"]}
    ctx = FakeContext(EmailDomain)              # somebody knows the domain: what is empty is really absent
    ctx.dns.add("example.com", "TXT", ['"v=spf1 -all"'])
    r = await run_module(EmailDomain, ctx, Entity("email", "a@example.com"))
    assert r.get("domain", "example.com").attrs["mail"]["accepts_mail"] is False
    assert ctx.dns.calls.count(("example.com", "MX")) == 1
