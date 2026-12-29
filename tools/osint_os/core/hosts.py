"""What a host name, an address or a mailbox says about whose it is. Offline and rough on purpose: enough to
decide what is shown first (``leads``) and which sites have something in common (``findings``)."""
from __future__ import annotations

import functools
import ipaddress
import re
from collections.abc import Iterable

_SECOND = frozenset("co com or org ne net go gov gob ac edu re pe mil nom ltd plc me in".split())
_REGIONS = frozenset("seoul busan daegu incheon gwangju daejeon ulsan gyeonggi gangwon chungbuk chungnam "
                     "jeonbuk jeonnam gyeongbuk gyeongnam jeju".split())
#: every name below these belongs to another customer
_HOSTED = frozenset(
    "github.io gitlab.io tistory.com blogspot.com wordpress.com tumblr.com substack.com notion.site "
    "medium.com cafe24.com myshopify.com imweb.me modoo.at wixsite.com weebly.com square.site webflow.io "
    "vercel.app netlify.app pages.dev workers.dev web.app firebaseapp.com herokuapp.com onrender.com fly.dev "
    "azurewebsites.net cloudfront.net amazonaws.com".split())
#: Shared by customers who do not know each other: one address says nothing. CloudFront's large blocks are
#: from ip-ranges.amazonaws.com (2026-12-29), the others are long-standing ones; a missing one only costs a
#: weak lead.
_SHARED = tuple(ipaddress.ip_network(x) for x in (
    # Cloudflare
    "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 "
    "190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 "
    "104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 "
    "2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32 "
    # Fastly, GitHub Pages
    "151.101.0.0/16 199.232.0.0/16 146.75.0.0/17 2a04:4e40::/29 185.199.108.0/22 2606:50c0:8000::/46 "
    # CloudFront
    "3.160.0.0/13 3.168.0.0/14 13.32.0.0/15 13.35.0.0/16 13.224.0.0/14 13.249.0.0/16 18.64.0.0/14 "
    "18.154.0.0/15 18.160.0.0/15 18.164.0.0/15 18.172.0.0/15 18.238.0.0/15 18.244.0.0/15 52.84.0.0/15 "
    "54.182.0.0/16 54.192.0.0/16 54.230.0.0/17 65.8.0.0/16 65.9.0.0/17 99.84.0.0/16 99.86.0.0/16 "
    "108.138.0.0/15 108.156.0.0/14 143.204.0.0/16 2600:9000::/28 "
    # Akamai, Google's front ends
    "2.16.0.0/13 23.0.0.0/12 23.32.0.0/11 23.192.0.0/11 95.100.0.0/15 104.64.0.0/10 184.24.0.0/13 "
    "142.250.0.0/15 172.217.0.0/16 216.58.192.0/19 216.239.32.0/19 2a00:1450::/32 2607:f8b0::/32 "
    # Vercel, Shopify, Squarespace, Wix
    "76.76.21.0/24 23.227.38.0/24 198.185.159.0/24 198.49.23.0/24 185.230.60.0/22").split())
_SHARED_NAME = re.compile(r"(?i)cloudflare|fastly|akamai|cloudfront|incapsula|imperva|sucuri|edgecast|cdn77"
                          r"|bunny|cdnetworks|shopify|squarespace|wix\.com|automattic|github|netlify|vercel")
_SNAPSHOT = re.compile(r"(?i)https?://web\.archive\.org/web/(\d{4,14})(?:[a-z]{2}_)?/(https?://.+)")
#: mailboxes for reports about a network or a domain: never the person or shop behind a site
_ROLE = re.compile(r"(?i)(?:abuse|hostmaster|postmaster|noc|dns[._-]?(?:admin|master|tech)?|dmarc[\w.-]*|rua"
                   r"|ruf|mailer-daemon|domain[._-]?(?:admin|abuse|tech)|ip[._-]?admin|registrar|registry|ripe|arin"
                   r"|lir|spam|mailauth[\w.-]*)(?:[+._-].*)?")
_MAYBE_ROLE = re.compile(r"(?i)(?:admin|administrator|webmaster|root|domains?|info|support|sysadmin|tech)")


@functools.lru_cache(20_000)
def site_of(host: str) -> str:
    """The part of a host name that somebody registered: ``www.shop.co.kr`` -> ``shop.co.kr``."""
    labels = host.lower().rstrip(".").removeprefix("*.").split(".")
    second = len(labels[-1]) == 2 and len(labels) > 2 and labels[-2] in _SECOND
    region = labels[-1] == "kr" and len(labels) > 2 and labels[-2] in _REGIONS
    return ".".join(labels[-3 if second or region or ".".join(labels[-2:]) in _HOSTED else -2:])


def unrelated(hosts: Iterable[str]) -> list[str]:
    """The registered names among ``hosts``, when at least two of them are called differently; else [].
    ``shop.com`` and ``shop.co.kr`` are one name at two registries."""
    sites = sorted({site_of(h) for h in hosts})
    return sites if len({s.partition(".")[0] for s in sites}) > 1 else []


@functools.lru_cache(20_000)
def shared_address(ip: str) -> bool:
    """An address of a CDN or another service that puts strangers behind one address."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == net.version and a in net for net in _SHARED)


def shared_network(name: object) -> bool:
    """The name of an AS or netblock of such a service."""
    return isinstance(name, str) and _SHARED_NAME.search(name[:300]) is not None


def snapshot_of(url: str) -> tuple[str, str] | None:
    """(live address, time) of a copy at web.archive.org."""
    if (m := _SNAPSHOT.fullmatch(url)) is None:
        return None
    return re.sub(r"^(http://[^/:]+):80(?=/|$)|^(https://[^/:]+):443(?=/|$)", r"\1\2", m[2]), m[1]


def role_mailbox(address: str) -> bool:
    return _ROLE.fullmatch(address.partition("@")[0]) is not None


def maybe_role_mailbox(address: str) -> bool:
    """Also names that a small site uses for its real contact: they count as a role only when nothing but a
    technical record names them."""
    return role_mailbox(address) or _MAYBE_ROLE.fullmatch(address.partition("@")[0]) is not None
