"""Ten task groups over the upstream categories (contract G2).

A category missing from both CATEGORY and LEFT_OUT fails the tests, so a new upstream heading is a decision and
never a silent gap. SECTION moves single subheadings to the group where a person would look for them.
"""
from __future__ import annotations

GROUPS = ("photo", "map", "people", "domain", "company", "contact", "crypto", "archive", "transport", "other")

CATEGORY: dict[str, str] = {
    "Image Search": "photo", "Image Analyze": "photo", "Video editing and analyze": "photo",
    "Sound indefication and analyze": "photo", "Sound search and analyze": "photo",
    "Maps, Geolocation and Transport": "map",
    "Social Media": "people", "Messengers": "people", "Nicknames": "people",
    "Domain/IP/Links": "domain", "IOT": "domain",
    "Company information search": "company", "Bank information search": "company",
    "Brand/trademark information search": "company", "Tender/shipment information search": "company",
    "Advertisment intelligence": "company", "Real estate": "company",
    "Emails": "contact", "MBOX files": "contact", "Phone numbers": "contact",
    "Universal Contact Search and Leaks Search": "contact",
    "Cryptocurrencies": "crypto", "NFT": "crypto",
    "Archives": "archive", "Web capturing tools": "archive",
    "Amazon": "other", "Apps and programs": "other", "Browser analyze": "other", "Code": "other",
    "Databases and data analyzes": "other", "Datasets": "other", "Factchecking": "other", "Files": "other",
    "IMEI and serial numbers": "other", "Keywords, trends, news analytics": "other",
    "Language/translation tools": "other", "Movies": "other", "My Projects": "other", "Netflix": "other",
    "Online OS Emulators": "other", "Routine/Data Extraction Automation": "other", "Science": "other",
    "Search engines": "other", "Text Analyze": "other", "Tools collections/toolkits": "other",
    "Virtual Machines/Linux distributions": "other", "Visualization tools": "other",
}

#: (category, subcategory) -> another group than the rest of the category
SECTION: dict[tuple[str, str], str] = {
    ("Maps, Geolocation and Transport", "Aviation"): "transport",
    ("Maps, Geolocation and Transport", "Maritime"): "transport",
    ("Maps, Geolocation and Transport", "Railway"): "transport",
    ("Maps, Geolocation and Transport", "Transport"): "transport",
    ("Maps, Geolocation and Transport", "Military tracking"): "transport",
    ("Domain/IP/Links", "Dorks/Pentest/Vulnerabilities"): "other",
    ("Domain/IP/Links", "Wordlists generators"): "other",
}

#: category -> why nothing of it is on the tools page
LEFT_OUT: dict[str, str] = {
    "Passwords": "use of other people's credentials (guidelines, section 6)",
    "Sock Puppets": "makes up people, faces and card numbers; it finds nothing",
    "NOOSINT tools": "not for investigations, as the source list itself says",
    "IDs": "takes apart national identity numbers, which OSINT OS never looks up",
}
SECTIONS_LEFT_OUT: dict[tuple[str, str], str] = {
    ("Image Search", "Face search"): "face recognition",
    ("Image Analyze", "Face recognition and detection"): "face recognition",
}

#: single items that carry no restricted flag although their own description says what they do; by link
ITEMS_LEFT_OUT: dict[str, str] = {
    "https://github.com/nodauf/GoMapEnum": "tries passwords",
    "https://github.com/mnismt/CompressedCrack": "tries passwords",
    "https://stevemorse.org/ssn/ssn.html": "takes apart national identity numbers",
}

def group_of(category: str, subcategory: str | None, url: str = "") -> str | None:
    """Task group, or None for what stays out of the tools page. A heading that is new in a data update of the
    catalog is shown under ``other``."""
    key = (category, subcategory or "")
    if category in LEFT_OUT or key in SECTIONS_LEFT_OUT or url.rstrip("/") in ITEMS_LEFT_OUT:
        return None
    return SECTION.get(key) or CATEGORY.get(category, "other")
