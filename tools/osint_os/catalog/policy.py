"""Items that must not be offered although nothing in their upstream text or flags says so.

Both tables hold per address: every other entry with the same URL is treated the same (``same_link``). Look at them
again whenever the source list is updated; upstream text is the only hint for a new one.
"""
from __future__ import annotations

_LEAK = "looks people up in leaked or stolen data"
_ACCOUNT = "tells whether a phone number or mail address has an account somewhere"
_BROKER = "sells or shows private contact data of private persons"
_SECRETS = "works with keys, tokens or passwords of other people"
_STALK = "follows a private person, or shows what the person has hidden"
_FACE = "finds people by their face"

#: id -> why (guidelines, section 6)
RESTRICTED: dict[str, str] = {
    "435-627-630-indexed-items-from-that-facebook-dump-of-recent": _LEAK, "related-list": _LEAK,
    "findemail": _LEAK,
    "chismodon": _LEAK, "semid-osint-framework": _LEAK, "have-i-been-sold": _LEAK,
    "apleph-open-search": _LEAK,
    "dark-web-scraper": _LEAK, "slash": _LEAK, "infohound": _LEAK, "osinthunter": _LEAK, "e4gl30s1nt": _LEAK,
    "recon-spider": _LEAK, "s-i-g-i-t": _LEAK, "moriarty-project": _LEAK, "zehef": _LEAK,
    "universalsearchbot": _LEAK,
    "sovaweb": _LEAK,
    "holehe": _ACCOUNT, "telegram-phone-number-checker": _ACCOUNT, "telescan": _ACCOUNT, "osint-sx": _ACCOUNT,
    "defastra": _ACCOUNT, "castrickclues": _ACCOUNT, "noimosiny": _ACCOUNT, "osint-industries": _ACCOUNT,
    "opsis": _ACCOUNT, "geemail-user-finder": _ACCOUNT, "mailcat": _ACCOUNT, "mailfoguess": _ACCOUNT,
    "vedbex-com-tools-email2skype": _ACCOUNT, "whatsapp-checker": _ACCOUNT, "watools-io": _ACCOUNT,
    "ghunt": _ACCOUNT, "ghunt-online-version": _ACCOUNT, "duolingosint": _ACCOUNT,
    "prot1ntelligence": _ACCOUNT,
    "oh365userfinder": _ACCOUNT, "onedrive-enumeration-tool": _ACCOUNT, "digital-footprint-check": _ACCOUNT,
    "lullar": _ACCOUNT, "usersearch-org": _ACCOUNT, "sherlockeye": _ACCOUNT, "phunter": _ACCOUNT,
    "blackbird": _ACCOUNT, "mr-holmes": _ACCOUNT,
    "homemetry": _BROKER, "singlehire": _BROKER, "that-s-them-people-search": _BROKER, "spydialer": _BROKER,
    "anywho": _BROKER, "linkfinder-ai": _BROKER,
    "telegram-bot-dumper": _SECRETS, "tosint-telegram-osint": _SECRETS, "teletracker": _SECRETS,
    "slack-pirate": _SECRETS, "astraahome": _SECRETS, "api-guesser": _SECRETS, "secretfinder": _SECRETS,
    "jsleak": _SECRETS, "dumpsterdiver": _SECRETS, "gomapenum": _SECRETS, "psudohash": _SECRETS,
    "compressedcrack": _SECRETS, "pyhtools": _SECRETS, "credit-osint": _SECRETS, "h3x-cctv": _SECRETS,
    "insecam-org": _SECRETS,
    "telegram-nearby-map": _STALK, "vk-city4me-com": _STALK, "sleeping-time": _STALK, "tenai": _STALK,
    "tiktok-stalker": _STALK, "osint-san": _STALK,
    "lenso": _FACE, "tiktok-image-search": _FACE, "twitter-x-image-search": _FACE, "daprofiler": _FACE,
}

#: id -> how we know that it is gone (upstream has not marked it)
DEAD: dict[str, str] = {
    "alexa": "closed in May 2022, https://www.alexa.com/minisiteinfo/",
    "copernicus-open-access-hub": "closed in 2023, https://www.sinergise.com/en/node/363",
    "sentinel-hub-eo-browser": "closed on 20 March 2026, https://community.planet.com/product-updates/"
                               "important-update-sunset-of-eo-browser-and-sentinel-hub-dashboard-6426",
    "emporis-buildings-map": "closed in 2022, https://en.wikipedia.org/wiki/Emporis",
    "skypehunt": "Skype closed on 5 May 2025",
    "youtube-metadata-viewer": "offline, as its own description says",
    "cyclect": "the link is an offer to sell the domain",
}


def link(url: object) -> str:
    """One form for the spellings of an address: scheme, ``www.``, letter case, fragment and last slash do not count."""
    text = str(url or "").strip().lower().partition("#")[0]
    return text.removeprefix("https://").removeprefix("http://").removeprefix("www.").rstrip("/")
