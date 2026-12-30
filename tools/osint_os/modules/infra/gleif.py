"""Organization modules (passive).

infra.gleif — Legal Entity Identifier (LEI) records from the GLEIF public API (JSON:API, no key)::

    GET https://api.gleif.org/api/v1/lei-records?filter[fulltext]=<name>&page[size]=<n>

Each ``data[]`` item is ``{"type": "lei-records", "id": <LEI>, "attributes": {"lei", "entity":
{"legalName": {"name"}, "otherNames", "legalAddress", "headquartersAddress", "jurisdiction",
"status", "registeredAs", "registeredAt", "legalForm", "creationDate", ...}, "registration":
{"status", "initialRegistrationDate", "lastUpdateDate", "nextRenewalDate", ...}, "bic", "ocid"}}``.
Full-text matches are *candidates*, not identifications: every result is emitted as its own
organization entity with the match noted on the relation, never merged into the input.

infra.org_registry_links — analyst links to company-registry search pages (OpenCorporates,
GLEIF, UK Companies House, SEC EDGAR, Wikidata). No network; nothing is scraped.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import quote, quote_plus

from ...core.entities import Entity, Finding
from ...core.module import Context, Module
from ._common import as_dict, as_list, business_note, fetch_json, info, mk, opt_int, rel, s

API = "https://api.gleif.org/api/v1/lei-records"
_LEI = re.compile(r"[0-9A-Z]{18}[0-9]{2}")
_OCID = re.compile(r"[a-z]{2}(?:_[a-z]{2})?/[A-Za-z0-9._\-]{1,64}")
MAX_QUERY = 200


def _addr(a: Any) -> dict[str, Any] | None:
    a = as_dict(a)
    lines = [x for x in (s(v, 200) for v in as_list(a.get("addressLines"), 4)) if x]
    out = {
        "lines": lines or None,
        "city": s(a.get("city"), 100),
        "region": s(a.get("region"), 20),
        "country": s(a.get("country"), 4),
        "postal_code": s(a.get("postalCode"), 20),
    }
    out = {k: v for k, v in out.items() if v is not None}
    return out or None


def registry_links(name: str) -> dict[str, str]:
    q = quote_plus(name)
    return {
        "opencorporates": f"https://opencorporates.com/companies?q={q}",
        "gleif_search": f"https://search.gleif.org/#/search/simpleSearch={quote(name, safe='')}",
        "uk_companies_house": f"https://find-and-update.company-information.service.gov.uk/search/companies?q={q}",
        "sec_edgar": f"https://www.sec.gov/cgi-bin/browse-edgar?company={q}&action=getcompany",
        "wikidata": f"https://www.wikidata.org/w/index.php?search={q}",
    }


class Gleif(Module):
    name = "infra.gleif"
    title = "GLEIF LEI search"
    title_ko = "GLEIF 법인 식별 번호(LEI) 검색"
    description = "Legal Entity Identifier records (legal name, jurisdiction, addresses, status) from GLEIF."
    description_ko = "GLEIF에서 법인의 LEI 기록(법적 이름, 관할, 주소, 상태)을 찾아요."
    category = "infra"
    input_types = frozenset({"organization"})
    output_types = frozenset({"organization"})
    level = "passive"
    hosts = ("api.gleif.org",)
    rate_per_host = 1.0
    timeout = 60.0
    catalog_refs = ()
    history = True          # the best matches of a search: one that falls out of them is not gone
    probe = ("organization", "Deutsche Bank")  # a bank has to have an LEI

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        if (note := business_note(entity, "gleif")) is not None:
            yield note
            return
        query = entity.value.strip()
        if len(query) < 2 or len(query) > MAX_QUERY:
            yield info("gleif: organization name too short or too long, nothing asked",
                       "not_a_name_there" if len(query) < 2 else "text_too_long")
            return
        size = opt_int(ctx, n, "max_results", 10, 1, 50)
        params = {"filter[fulltext]": query, "page[size]": str(size)}
        f = await fetch_json(
            ctx,
            API,
            what="gleif",
            params=params,
            headers={"Accept": "application/vnd.api+json"},
            max_bytes=5_000_000,
            timeout=30.0,
        )
        if f is None:
            return
        yield f.evidence
        ev = f.evidence.sha256
        doc = as_dict(f.data)
        total = as_dict(as_dict(doc.get("meta")).get("pagination")).get("total")
        records = as_list(doc.get("data"), size)
        if not records:
            yield info("gleif: no LEI records matched", "no_result")
            return
        emitted = 0
        for rec in records:
            rec = as_dict(rec)
            attrs = as_dict(rec.get("attributes"))
            lei = s(attrs.get("lei") or rec.get("id"), 20)
            if not lei or not _LEI.fullmatch(lei):
                continue
            ent = as_dict(attrs.get("entity"))
            reg = as_dict(attrs.get("registration"))
            legal = s(as_dict(ent.get("legalName")).get("name"), 300)
            if not legal:
                continue
            other = [
                x for x in (s(as_dict(o).get("name"), 300) for o in as_list(ent.get("otherNames"), 10)) if x
            ]
            ocid = s(attrs.get("ocid"), 100)
            ocid = ocid if ocid and _OCID.fullmatch(ocid) else None
            lei_info = {
                "lei": lei,
                "legal_name": legal,
                "other_names": other or None,
                "jurisdiction": s(ent.get("jurisdiction"), 10),
                "entity_status": s(ent.get("status"), 30),
                "legal_form": s(as_dict(ent.get("legalForm")).get("id"), 20),
                "registered_as": s(ent.get("registeredAs"), 100),
                "registration_authority": s(as_dict(ent.get("registeredAt")).get("id"), 20),
                "category": s(ent.get("category"), 30),
                "created": s(ent.get("creationDate"), 40),
                "legal_address": _addr(ent.get("legalAddress")),
                "headquarters_address": _addr(ent.get("headquartersAddress")),
                "registration_status": s(reg.get("status"), 30),
                "initial_registration": s(reg.get("initialRegistrationDate"), 40),
                "last_update": s(reg.get("lastUpdateDate"), 40),
                "next_renewal": s(reg.get("nextRenewalDate"), 40),
                "bic": [x for x in (s(b, 11) for b in as_list(attrs.get("bic"), 10)) if x] or None,
                "gleif_url": f"https://search.gleif.org/#/record/{lei}",
                "api_url": f"{API}/{lei}",
                "opencorporates_url": f"https://opencorporates.com/companies/{ocid}" if ocid else None,
            }
            lei_info = {k: v for k, v in lei_info.items() if v is not None}
            # lists, because several LEIs can share one legal name (= one entity id) and the case
            # store unions lists on merge while scalar attrs would overwrite each other
            org = mk("organization", legal, n, evidence=ev, leis=[lei], gleif_records=[lei_info])
            if org is None:
                continue
            yield org
            if org.id != entity.id:
                # a full-text hit is a candidate, never an identification
                yield rel(entity, org, "mentions", n, via="gleif_fulltext", candidate=True, lei=lei)
            emitted += 1
        if isinstance(total, int) and not isinstance(total, bool) and total > len(records):
            yield info(f"gleif: {total} matching LEI records, showing the first {len(records)}",
                       "more_matches")
        if not emitted:
            yield info("gleif: no usable LEI records in the answer")


#: no address of a form: none that takes a number is documented by its owner
_BY_HAND = "; Hometax of the National Tax Service shows whether the business is active: type the number there"


class OrgRegistryLinks(Module):
    name = "infra.org_registry_links"
    title = "Company registry search links"
    title_ko = "기업 등록부 검색 링크"
    description = "OpenCorporates, GLEIF, Companies House, SEC EDGAR and Wikidata search links (no network)."
    description_ko = (
        "OpenCorporates, GLEIF, Companies House, SEC EDGAR, Wikidata 검색 링크를 만듭니다(네트워크 "
        "사용 안 함)."
    )
    category = "infra"
    input_types = frozenset({"organization"})
    output_types = frozenset({"organization"})
    level = "passive"
    hosts = ()
    timeout = 5.0
    catalog_refs = ()
    volatile_attrs = ("*",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        if (note := business_note(entity, "company registers", _BY_HAND)) is not None:
            yield note
            return
        name = entity.value.strip()[:MAX_QUERY]
        upd = mk("organization", entity.value, self.name, registry_links=registry_links(name))
        if upd:
            yield upd
