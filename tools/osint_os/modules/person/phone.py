"""person.phone — offline phone-number normalisation (no network, no libphonenumber).

* E.164 form from ``+<cc><nsn>``, ``00<cc><nsn>`` (international dialling prefix) or, when the
  setting ``modules."person.phone".default_calling_code`` is set (e.g. ``"82"``), a national
  number (one leading trunk ``0`` dropped, except where the 0 is part of the number: IT/SM/VA).
* Country from the ITU-T E.164 country-code table below (prefix-free → longest match). NANP
  (+1) is narrowed by area code for Canada and the Caribbean/Pacific members.
* Length sanity: E.164 allows at most 15 digits; for common countries the national
  significant number (NSN) length range is checked too. "plausible" is not "assigned":
  nothing here proves a number exists or who holds it.
* Analyst search links (Google/Bing/DuckDuckGo/...) as attributes — never fetched.

Table source: ITU-T E.164 "List of ITU-T Recommendation E.164 assigned country codes"
(Complement to E.164, 2023 edition) and the NANPA area-code assignments; NSN length ranges
follow the national numbering plans as published to the ITU. Kept deliberately small.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module
from ._common import mk, opt, rel
from ._links import catalog_tools, search_links

# ITU-T E.164 country calling codes -> ISO 3166-1 alpha-2 (or a label for non-geographic codes).
CALLING_CODES: dict[str, tuple[str, ...]] = {
    "1": ("US", "CA"),  # NANP, refined by area code below
    "7": ("RU", "KZ"),
    "20": ("EG",),
    "27": ("ZA",),
    "30": ("GR",),
    "31": ("NL",),
    "32": ("BE",),
    "33": ("FR",),
    "34": ("ES",),
    "36": ("HU",),
    "39": ("IT", "VA"),
    "40": ("RO",),
    "41": ("CH",),
    "43": ("AT",),
    "44": ("GB", "GG", "IM", "JE"),
    "45": ("DK",),
    "46": ("SE",),
    "47": ("NO", "SJ"),
    "48": ("PL",),
    "49": ("DE",),
    "51": ("PE",),
    "52": ("MX",),
    "53": ("CU",),
    "54": ("AR",),
    "55": ("BR",),
    "56": ("CL",),
    "57": ("CO",),
    "58": ("VE",),
    "60": ("MY",),
    "61": ("AU", "CX", "CC"),
    "62": ("ID",),
    "63": ("PH",),
    "64": ("NZ",),
    "65": ("SG",),
    "66": ("TH",),
    "81": ("JP",),
    "82": ("KR",),
    "84": ("VN",),
    "86": ("CN",),
    "90": ("TR",),
    "91": ("IN",),
    "92": ("PK",),
    "93": ("AF",),
    "94": ("LK",),
    "95": ("MM",),
    "98": ("IR",),
    "211": ("SS",),
    "212": ("MA", "EH"),
    "213": ("DZ",),
    "216": ("TN",),
    "218": ("LY",),
    "220": ("GM",),
    "221": ("SN",),
    "222": ("MR",),
    "223": ("ML",),
    "224": ("GN",),
    "225": ("CI",),
    "226": ("BF",),
    "227": ("NE",),
    "228": ("TG",),
    "229": ("BJ",),
    "230": ("MU",),
    "231": ("LR",),
    "232": ("SL",),
    "233": ("GH",),
    "234": ("NG",),
    "235": ("TD",),
    "236": ("CF",),
    "237": ("CM",),
    "238": ("CV",),
    "239": ("ST",),
    "240": ("GQ",),
    "241": ("GA",),
    "242": ("CG",),
    "243": ("CD",),
    "244": ("AO",),
    "245": ("GW",),
    "246": ("IO",),
    "247": ("AC",),
    "248": ("SC",),
    "249": ("SD",),
    "250": ("RW",),
    "251": ("ET",),
    "252": ("SO",),
    "253": ("DJ",),
    "254": ("KE",),
    "255": ("TZ",),
    "256": ("UG",),
    "257": ("BI",),
    "258": ("MZ",),
    "260": ("ZM",),
    "261": ("MG",),
    "262": ("RE", "YT"),
    "263": ("ZW",),
    "264": ("NA",),
    "265": ("MW",),
    "266": ("LS",),
    "267": ("BW",),
    "268": ("SZ",),
    "269": ("KM",),
    "290": ("SH", "TA"),
    "291": ("ER",),
    "297": ("AW",),
    "298": ("FO",),
    "299": ("GL",),
    "350": ("GI",),
    "351": ("PT",),
    "352": ("LU",),
    "353": ("IE",),
    "354": ("IS",),
    "355": ("AL",),
    "356": ("MT",),
    "357": ("CY",),
    "358": ("FI", "AX"),
    "359": ("BG",),
    "370": ("LT",),
    "371": ("LV",),
    "372": ("EE",),
    "373": ("MD",),
    "374": ("AM",),
    "375": ("BY",),
    "376": ("AD",),
    "377": ("MC",),
    "378": ("SM",),
    "379": ("VA",),
    "380": ("UA",),
    "381": ("RS",),
    "382": ("ME",),
    "383": ("XK",),
    "385": ("HR",),
    "386": ("SI",),
    "387": ("BA",),
    "389": ("MK",),
    "420": ("CZ",),
    "421": ("SK",),
    "423": ("LI",),
    "500": ("FK",),
    "501": ("BZ",),
    "502": ("GT",),
    "503": ("SV",),
    "504": ("HN",),
    "505": ("NI",),
    "506": ("CR",),
    "507": ("PA",),
    "508": ("PM",),
    "509": ("HT",),
    "590": ("GP", "BL", "MF"),
    "591": ("BO",),
    "592": ("GY",),
    "593": ("EC",),
    "594": ("GF",),
    "595": ("PY",),
    "596": ("MQ",),
    "597": ("SR",),
    "598": ("UY",),
    "599": ("CW", "BQ"),
    "670": ("TL",),
    "672": ("NF", "AQ"),
    "673": ("BN",),
    "674": ("NR",),
    "675": ("PG",),
    "676": ("TO",),
    "677": ("SB",),
    "678": ("VU",),
    "679": ("FJ",),
    "680": ("PW",),
    "681": ("WF",),
    "682": ("CK",),
    "683": ("NU",),
    "685": ("WS",),
    "686": ("KI",),
    "687": ("NC",),
    "688": ("TV",),
    "689": ("PF",),
    "690": ("TK",),
    "691": ("FM",),
    "692": ("MH",),
    "850": ("KP",),
    "852": ("HK",),
    "853": ("MO",),
    "855": ("KH",),
    "856": ("LA",),
    "880": ("BD",),
    "886": ("TW",),
    "960": ("MV",),
    "961": ("LB",),
    "962": ("JO",),
    "963": ("SY",),
    "964": ("IQ",),
    "965": ("KW",),
    "966": ("SA",),
    "967": ("YE",),
    "968": ("OM",),
    "970": ("PS",),
    "971": ("AE",),
    "972": ("IL",),
    "973": ("BH",),
    "974": ("QA",),
    "975": ("BT",),
    "976": ("MN",),
    "977": ("NP",),
    "992": ("TJ",),
    "993": ("TM",),
    "994": ("AZ",),
    "995": ("GE",),
    "996": ("KG",),
    "998": ("UZ",),
}
# Non-geographic E.164 codes (global services).
NON_GEOGRAPHIC: dict[str, str] = {
    "800": "international freephone (UIFN)",
    "808": "international shared cost",
    "870": "Inmarsat",
    "878": "universal personal telecommunications",
    "881": "global mobile satellite (GMSS)",
    "882": "international networks",
    "883": "international networks",
    "888": "OCHA (disaster relief)",
    "979": "international premium rate",
}

# NSN length ranges (min, max) for common countries; others only get the generic E.164 check.
NSN_LENGTHS: dict[str, tuple[int, int]] = {
    "1": (10, 10),
    "7": (10, 10),
    "20": (8, 10),
    "27": (9, 9),
    "30": (10, 10),
    "31": (9, 9),
    "32": (8, 9),
    "33": (9, 9),
    "34": (9, 9),
    "36": (8, 9),
    "39": (6, 11),
    "40": (9, 9),
    "41": (9, 9),
    "43": (4, 13),
    "44": (7, 10),
    "45": (8, 8),
    "46": (6, 10),
    "47": (5, 8),
    "48": (9, 9),
    "49": (5, 13),
    "51": (8, 9),
    "52": (10, 10),
    "53": (6, 8),
    "54": (10, 11),
    "55": (10, 11),
    "56": (9, 9),
    "57": (8, 10),
    "58": (10, 10),
    "60": (7, 10),
    "61": (5, 9),
    "62": (7, 12),
    "63": (8, 10),
    "64": (8, 10),
    "65": (8, 8),
    "66": (8, 9),
    "81": (9, 10),
    "82": (8, 10),
    "84": (9, 10),
    "86": (7, 11),
    "90": (10, 10),
    "91": (10, 10),
    "92": (8, 10),
    "93": (9, 9),
    "94": (9, 9),
    "95": (6, 10),
    "98": (10, 10),
    "351": (9, 9),
    "352": (4, 11),
    "353": (7, 9),
    "358": (5, 12),
    "380": (9, 9),
    "420": (9, 9),
    "852": (8, 8),
    "886": (8, 9),
    "966": (9, 9),
    "971": (8, 9),
    "972": (8, 9),
}

# NANP area codes outside the US (NANPA). Unlisted valid area codes are reported as US.
NANP_AREA: dict[str, str] = {
    **{
        a: "CA"
        for a in (
            "204 226 236 249 250 257 263 289 306 343 354 365 367 368 382 387 403 416 418 428 431 "
            "437 438 450 460 468 474 506 514 519 548 579 581 584 587 600 604 613 622 639 647 672 "
            "683 705 709 742 753 778 780 782 807 819 825 867 873 879 902 905 942"
        ).split()
    },
    "242": "BS",
    "246": "BB",
    "264": "AI",
    "268": "AG",
    "284": "VG",
    "340": "VI",
    "345": "KY",
    "441": "BM",
    "473": "GD",
    "649": "TC",
    "658": "JM",
    "876": "JM",
    "664": "MS",
    "670": "MP",
    "671": "GU",
    "684": "AS",
    "721": "SX",
    "758": "LC",
    "767": "DM",
    "784": "VC",
    "787": "PR",
    "939": "PR",
    "809": "DO",
    "829": "DO",
    "849": "DO",
    "868": "TT",
    "869": "KN",
}
# Countries whose leading 0 is part of the national number (no trunk prefix to drop).
_KEEP_LEADING_ZERO = {"39", "378", "379"}
_E164_MAX = 15


def split_calling_code(digits: str) -> tuple[str, str] | None:
    """``"821012345678"`` -> ``("82", "1012345678")``; None for an unassigned code."""
    for n in (1, 2, 3):
        cc = digits[:n]
        if cc in CALLING_CODES or cc in NON_GEOGRAPHIC:
            return cc, digits[n:]
    return None


def analyse(value: str, default_cc: str | None = None) -> dict[str, object]:
    """Offline analysis of a normalised phone value (``+?\\d{5,17}``)."""
    out: dict[str, object] = {"input": value, "method": "offline ITU-T E.164 table"}
    notes: list[str] = []
    if value.startswith("+"):
        intl = value[1:]
        out["input_format"] = "international (+)"
    elif value.startswith("00") and len(value) > 4:
        intl = value[2:]
        out["input_format"] = "international (00 prefix)"
        notes.append("assumed '00' is the international dialling prefix")
    elif default_cc:
        nat = value
        if nat.startswith("0") and default_cc not in _KEEP_LEADING_ZERO:
            nat = nat[1:]
            notes.append("dropped national trunk prefix 0")
        intl = default_cc + nat
        out["input_format"] = f"national (default calling code +{default_cc})"
    else:
        out.update(
            valid=False,
            reason="no country calling code: write the number as +<country code>… or set "
            'modules."person.phone".default_calling_code',
        )
        return out
    split = split_calling_code(intl)
    if split is None:
        out.update(valid=False, reason="unassigned or unknown country calling code")
        return out
    cc, nsn = split
    e164 = f"+{cc}{nsn}"
    out.update(e164=e164, calling_code=cc, national_number=nsn)
    if cc in NON_GEOGRAPHIC:
        out["service"] = NON_GEOGRAPHIC[cc]
        out["countries"] = []
    elif cc == "1":
        area = nsn[:3]
        out["countries"] = [NANP_AREA.get(area, "US")]
        out["nanp_area_code"] = area
        if len(nsn) >= 4 and (area[:1] in "01" or nsn[3:4] in "01"):
            notes.append("NANP area code and exchange must start with 2-9")
            out["valid"] = False
    elif cc == "7":
        out["countries"] = ["KZ"] if nsn[:1] in ("6", "7") else ["RU"]
    else:
        out["countries"] = list(CALLING_CODES[cc])
    plausible = 4 <= len(nsn) and len(cc) + len(nsn) <= _E164_MAX
    rng = NSN_LENGTHS.get(cc)
    if rng is not None:
        out["expected_nsn_length"] = list(rng)
        plausible = plausible and rng[0] <= len(nsn) <= rng[1]
    if len(cc) + len(nsn) > _E164_MAX:
        notes.append("longer than the E.164 maximum of 15 digits")
    out["plausible_length"] = plausible
    out.setdefault("valid", plausible)
    if notes:
        out["notes"] = notes
    return out


def phone_query(info: dict[str, object]) -> str:
    e164 = str(info.get("e164") or info.get("input") or "")
    nsn = str(info.get("national_number") or "")
    variants = [f'"{e164}"']
    if e164.startswith("+"):
        variants.append(f'"{e164[1:]}"')
    if len(nsn) >= 7:
        variants.append(f'"{nsn}"')
    return " OR ".join(variants)


class PhoneNumber(Module):
    name = "person.phone"
    title = "Phone number (offline)"
    description = (
        "E.164 normalisation, country from the ITU calling code, length sanity check and "
        "search-engine links. Offline: no lookups, no carrier/HLR queries."
    )
    category = "person"
    input_types = frozenset({"phone"})
    output_types = frozenset({"phone"})
    level = "passive"
    hosts = ()
    timeout = 10.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        dcc = str(opt(ctx, n, "default_calling_code", "") or "").lstrip("+").strip()
        dcc = (
            dcc if re.fullmatch(r"\d{1,3}", dcc) and (dcc in CALLING_CODES or dcc in NON_GEOGRAPHIC) else None
        )
        info = analyse(entity.value, dcc)
        links = search_links(phone_query(info)) if info.get("e164") else {}
        tools = catalog_tools("phone", 10)
        upd = mk("phone", entity.value, n, phone=info, search_links=links, catalog_tools=tools)
        if upd is None:  # pragma: no cover - entity.value is already normalised
            return
        yield upd
        e164 = info.get("e164")
        if isinstance(e164, str) and e164 != entity.value:
            canon = mk("phone", e164, n, phone=info, search_links=links, derived_from_input=entity.value)
            if canon is not None:
                yield canon
                yield rel(upd, canon, "same_as", n, via="e164-normalisation")
