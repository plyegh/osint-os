"""media.hash_links — analyst links to public hash search pages, built offline (no network).

Nothing is contacted and no API is called: the module only attaches URLs for the analyst to
open by hand. Opening one discloses the hash to that service (a hash of a private document can
itself be sensitive), which is stated in the ``hash_links_note`` attribute. Live lookups belong
to infra.hashlookup (CIRCL, role ⑥).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from urllib.parse import quote

from ...core.entities import Entity, Finding
from ...core.module import Context, Module
from ._common import info, mk

ALGO_BY_LEN = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
NOTE = (
    "links only, nothing was queried; opening a link discloses this hash to that service "
    "(avoid for hashes of confidential files)"
)


def hash_links(h: str, algo: str | None) -> dict[str, str]:
    """``h`` is a normalised (lower-case hex) hash entity value; only hex reaches the URLs."""
    q = quote(h, safe="")
    links: dict[str, str] = {"google": f"https://www.google.com/search?q=%22{q}%22"}
    if algo in ("md5", "sha1", "sha256"):
        links.update(
            {
                "virustotal": f"https://www.virustotal.com/gui/search/{q}",
                "malwarebazaar": f"https://bazaar.abuse.ch/browse.php?search={algo}%3A{q}",
                "hybrid_analysis": f"https://www.hybrid-analysis.com/search?query={q}",
                "tria_ge": f"https://tria.ge/s?q={q}",
                "alienvault_otx": f"https://otx.alienvault.com/indicator/file/{q}",
                "circl_hashlookup": f"https://hashlookup.circl.lu/lookup/{algo}/{q}",
            }
        )
    if algo in ("md5", "sha256"):
        links["urlhaus"] = f"https://urlhaus.abuse.ch/browse.php?search={q}"
    return links


class HashLinks(Module):
    name = "media.hash_links"
    title = "Hash search links"
    title_ko = "해시 검색 링크"
    description = (
        "VirusTotal, MalwareBazaar, Hybrid Analysis, Triage, OTX, CIRCL hashlookup, URLhaus and "
        "Google links for an MD5/SHA-1/SHA-256 hash (links only, no network)."
    )
    description_ko = (
        "VirusTotal, MalwareBazaar, Hybrid Analysis 등에서 해시를 찾는 링크를 만듭니다(네트워크 사용 "
        "안 함)."
    )
    category = "media"
    input_types = frozenset({"hash"})
    output_types = frozenset({"hash"})
    level = "passive"
    hosts = ()
    timeout = 5.0
    catalog_refs = ()
    volatile_attrs = ("*",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        h = entity.value
        algo = ALGO_BY_LEN.get(len(h))  # by length only; an untrusted 'algorithm' attr is ignored
        if algo not in ("md5", "sha1", "sha256"):
            yield info(f"hash length {len(h)} matches no MD5/SHA-1/SHA-256: only a generic web search link")
        upd = mk("hash", h, self.name, algorithm=algo, hash_links=hash_links(h, algo), hash_links_note=NOTE)
        if upd:
            yield upd
