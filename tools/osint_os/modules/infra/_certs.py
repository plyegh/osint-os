"""The names on a certificate, for the three modules that read some.

Other sites on the same certificate are often the best lead to who runs a site: whoever asked for it
controlled all of them. A CDN or a hosting company does the same for customers who have never heard of each
other, so the number of sites on **one** certificate says how much it is worth.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from ...core.entities import LogEvent
from ._common import clip, first, info, mk, site_of

SHOWN = 10          # other sites named in the attribute and the note
FEW = 10            # so many other sites on one certificate can still be one operator's
MAX_NAMES = 100     # names kept with a certificate


def on_certificate(raw: Iterable[object], module: str) -> dict[str, Any]:
    """``names`` as they are written (``*.`` kept), ``san_dns_count`` of them and ``site_count``: how many
    registrable domains these are."""
    names = sorted({clip(x, 253).lower() for x in raw if isinstance(x, str) and x})
    return {"names": first(names, MAX_NAMES, "names"), "san_dns_count": len(names),
            "site_count": len(sites(names, module))}


def sites(names: Iterable[str], module: str) -> set[str]:
    return {site_of(d.value) for x in names if (d := mk("domain", x, module))}


def others(certs: Mapping[str, set[str]], dom: str) -> dict[str, Any]:
    """``certs``: certificate -> the sites on it. What to say of the ones ``dom`` does not belong to, first
    those that share a certificate with the fewest; {} when there are none."""
    own, least = site_of(dom), dict[str, int]()
    for group in certs.values():
        rest = group - {own}
        for x in rest:
            least[x] = min(least.get(x, len(rest)), len(rest))
    if not least:
        return {}
    order = sorted(least, key=lambda x: (least[x], x))
    return {"other_sites": order[:SHOWN], "other_site_count": len(order), "fewest_on_one": least[order[0]]}


def told(what: str, found: Mapping[str, Any], more: str = "") -> LogEvent:
    n, few = found["other_site_count"], found["fewest_on_one"] <= FEW
    names = ", ".join(found["other_sites"]) + (f" and {n - SHOWN} more" if n > SHOWN else "")
    hint = ("few unrelated sites on one certificate suggest one operator, which is a lead and no proof" if few
            else f"{found['fewest_on_one']} or more on one certificate suggest a hosting company or CDN, "
            "not one operator")
    return info(f"{what}: certificates of this domain also name {n} other site{'s'[:n > 1]}: {names}. "
                f"{hint[0].upper()}{hint[1:]}{more}", "shared_certificate")
