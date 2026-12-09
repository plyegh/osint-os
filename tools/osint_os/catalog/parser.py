"""Parser for the cipher387/osint_stuff_tool_collection README (GPL-3.0).

The README is **untrusted data**: every field is length-capped, control and bidi characters are
stripped, only ``http``/``https`` URLs are accepted, and nothing in it is ever executed or
interpolated into a command. Pure stdlib.

Structure of the upstream file (inspected at commit bc0d819, 2026-12-07):

* a "Table of contents" bullet list whose un-indented entries are the top-level categories and
  whose indented entries are their sub-sections (``- [Title](#anchor)``);
* headings of inconsistent depth (``#`` … ``####``) that carry the same anchors as
  ``### [](#anchor)Title`` — the TOC, not the heading depth, decides what is a category;
* tables ``| <marker> [Name](url) | description |`` — rows can lack the trailing pipe or wrap
  onto a following line;
* row markers: ``🪦`` dead service, ``🧩`` browser extension, ``🌐`` online service,
  ``🔧`` (unexplained upstream; recorded as marker ``wrench``).

CLI: ``python3 -m osint_os.catalog.parser README.md -o catalog.json [--commit SHA]``.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit

MAX_README_BYTES = 4 * 1024 * 1024
MAX_NAME = 200
MAX_DESC = 2000
MAX_URL = 2048
MAX_HEADING = 200
MAX_ITEMS = 20000
MAX_CONTINUATION_LINES = 3

SOURCE_REPO = "cipher387/osint_stuff_tool_collection"
SOURCE_LICENSE = "GPL-3.0"

# Canonical order of entity types (docs/contracts/entities.md).
ENTITY_TYPES = (
    "domain", "ip", "netblock", "asn", "url", "email", "username", "account", "person",
    "organization", "phone", "certificate", "technology", "file", "image", "geo", "hash",
    "crypto_address", "keyword",
)

MARKERS = {"🪦": "dead", "🧩": "extension", "🌐": "web", "🔧": "wrench"}

# Characters removed from all text: C0/C1 controls, DEL, zero-width and bidi controls.
_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)
_WS_RE = re.compile(r"\s+")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_ANCHOR_LINK_RE = re.compile(r"\[([^\]]*)\]\(#([^)\s]*)\)")
_TOC_RE = re.compile(r"^(\s*)[-*]\s+\[([^\]]+)\]\(#([^)\s]+)\)")
# [name](url "title") — name may contain one level of nested brackets.
_LINK_RE = re.compile(
    r"\[((?:[^\[\]]|\[[^\[\]]*\]){1,400})\]\(\s*<?([^)\s>]{1,4096})>?(?:\s+\"[^\"]*\")?\s*\)"
)
_SEP_RE = re.compile(r"^\|?\s*:?-{2,}")

_EXTENSION_HOSTS = (
    "chrome.google.com", "chromewebstore.google.com", "addons.mozilla.org",
    "microsoftedge.microsoft.com",
)
_BOT_HOSTS = ("t.me", "telegram.me")
_OTHER_HOSTS = (
    "play.google.com", "apps.apple.com", "itunes.apple.com", "gitlab.com", "codeberg.org",
    "bitbucket.org", "sourceforge.net", "pypi.org", "www.npmjs.com", "huggingface.co",
)
_GITHUB_RESERVED = {
    "topics", "marketplace", "orgs", "sponsors", "features", "apps", "settings", "collections",
    "search", "about", "login", "join", "explore", "trending", "site", "pricing", "enterprise",
}
_GH_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})$")


# --------------------------------------------------------------------------- text helpers
def clean_text(value: str, limit: int) -> str:
    """Strip control/bidi chars, collapse whitespace, cap length."""
    value = _CTRL_RE.sub(" ", value.replace("\t", " "))
    value = _WS_RE.sub(" ", value).strip()
    if len(value) > limit:
        value = value[: limit - 1].rstrip() + "…"
    return value


def slugify(value: str, limit: int = 60) -> str:
    value = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii")
    value = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return value[:limit].strip("-")


def safe_url(raw: str) -> str | None:
    """Return the URL if it is a plausible absolute http(s) URL, else ``None``."""
    raw = _CTRL_RE.sub("", raw).strip()
    if not raw or len(raw) > MAX_URL or any(c.isspace() for c in raw):
        return None
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    if parts.username or parts.password:
        return None
    return raw


def _host(url: str) -> str:
    host = (urlsplit(url).hostname or "").lower()
    return host.removeprefix("www.")


def github_repo(url: str) -> str | None:
    parts = urlsplit(url)
    if (parts.hostname or "").lower() not in ("github.com", "www.github.com"):
        return None
    segs = [s for s in parts.path.split("/") if s]
    if len(segs) < 2 or segs[0].lower() in _GITHUB_RESERVED:
        return None
    owner, name = segs[0], segs[1]
    name = name.removesuffix(".git")
    if not (_GH_NAME_RE.match(owner) and _GH_NAME_RE.match(name)):
        return None
    return f"{owner}/{name}"


def classify_kind(url: str, markers: list[str]) -> str:
    host = _host(url)
    if host == "github.com" or host == "gist.github.com":
        return "github"
    if "extension" in markers or any(host == h or host.endswith("." + h) for h in _EXTENSION_HOSTS):
        return "extension"
    if host in _BOT_HOSTS:
        return "bot"
    if host in _OTHER_HOSTS or host.replace("www.", "") in _OTHER_HOSTS:
        return "other"
    return "web"


# --------------------------------------------------------------------------- inference rules
# (regex over "category / subcategory", input types)
_SECTION_RULES: list[tuple[str, tuple[str, ...]]] = [
    (r"maps, geolocation|street view|satellite|geolocation|aviation|maritime|railway", ("geo",)),
    (r"domain/ip investigation", ("domain", "ip")),
    (r"subdomains|databases of domains|website traffic|cloudfare", ("domain",)),
    (r"website technology", ("domain", "url", "technology")),
    ((r"redirect lookup|url unshorteners|broken links|backlinks|cookies analyze|website analyze"
      r"|find directories|favicon"), ("url",)),
    (r"files metadata", ("url", "file")),
    (r"dorks/pentest", ("domain", "url")),
    (r"apk analysis|^files\b|mbox|sound|video editing", ("file",)),
    (r"^iot", ("ip",)),
    (r"cryptocurrencies|^nft", ("crypto_address",)),
    (r"^emails|gravatar", ("email",)),
    (r"^nicknames", ("username",)),
    (r"^phone numbers", ("phone",)),
    (r"universal contact search", ("email", "username", "phone", "person")),
    (r"^social media|^messengers", ("username", "account")),
    (r"^image search|^image analyze|exif", ("image",)),
    (r"^archives|web archives|warc", ("url",)),
    (r"company information|bank information|brand/trademark|tender/shipment|adint|advertisment",
     ("organization",)),
    (r"^passwords", ("hash",)),
    (r"^code$|^code /", ("keyword",)),
    (r"^search engines|keywords, trends|text analyze|factchecking|science|datasets",
     ("keyword",)),
    (r"^ids|imei", ("keyword",)),
]
_SECTION_RULES_C = [(re.compile(p, re.IGNORECASE), t) for p, t in _SECTION_RULES]

_DESC_RULES: list[tuple[str, tuple[str, ...]]] = [
    (r"\be-?mails?\b|\bemail address", ("email",)),
    (r"\bphone numbers?\b|\bphone\b|\bmsisdn\b", ("phone",)),
    (r"\busernames?\b|\bnicknames?\b|\bnicks?\b", ("username",)),
    (r"\bsub-?domains?\b|\bdomains?\b|\bwhois\b|\bdns\b", ("domain",)),
    (r"\bip(?:v4|v6)?\b(?![-.])|\bip[- ]address", ("ip",)),
    (r"\basns?\b|autonomous system", ("asn",)),
    (r"\bcertificates?\b|\bssl\b|\btls\b|crt\.sh", ("certificate",)),
    (r"\bimages?\b|\bphotos?\b|\bpictures?\b|\bscreenshots?\b", ("image",)),
    (r"\bexif\b|\bmetadata\b", ("file",)),
    (r"\bcoordinates\b|\bgeolocat|\blatitude\b|\bgeotag", ("geo",)),
    (r"\bbitcoin\b|\bbtc\b|\bethereum\b|\bwallets?\b|\bblockchain\b|\bcrypto", ("crypto_address",)),
    (r"\bhash(?:es)?\b|\bmd5\b|\bsha-?(?:1|256)\b", ("hash",)),
    (r"\burls?\b|\bwebsites?\b|\bweb ?pages?\b", ("url",)),
    (r"\bcompan(?:y|ies)\b|\borganizations?\b|\bbusiness(?:es)?\b", ("organization",)),
    (r"\bfull name\b|\bfirst and last name\b|\bpeople search\b|\bperson\b", ("person",)),
    (r"\btechnolog(?:y|ies)\b|\btech stack\b|\bcms\b", ("technology",)),
]
_DESC_RULES_C = [(re.compile(p, re.IGNORECASE), t) for p, t in _DESC_RULES]

_LEAK_RE = re.compile(
    r"\bbreach(?:es|ed)?\b|\bpwned\b|stealer|combolist|dehashed|\bpassword dumps?\b"
    r"|hacked databases?|ransomware leaks|leak exposure|\bleak sites\b|(?:has|have) been leaked"
    r"|\b(?:data|personal data|credentials?|passwords?|e-?mails?) leaks?\b"
    r"|\bleaked[- ](?:passwords?|credentials?|data(?:sets?|bases?)?|e-?mails?|accounts?)\b"
    r"|\bin (?:data )?leaks\b|sensitive user data",
    re.IGNORECASE,
)
_LEAK_NAME_RE = re.compile(r"breach|pwn|dehash|stealer|psbdmp|leak ?peek|leak ?search|checkleaked|leakey", re.IGNORECASE)
_CRED_RE = re.compile(
    r"default (?:passwords?|credentials)|password hash cracker|\bpassword crack|hash cracking"
    r"|logins? and passwords?|passwords? for public accounts"
    r"|(?:leaked|default|stolen|validates?) (?:for )?(?:leaked )?credentials|credential stuffing",
    re.IGNORECASE,
)
_FACE_RE = re.compile(
    r"face recognition|facial recognition|face search|search (?:by|for) (?:a )?faces?"
    r"|faces? (?:search|matching|comparison|detection)|find (?:a )?person by (?:a )?photo"
    r"|similar faces|pimeyes|facecheck|findclone",
    re.IGNORECASE,
)
_FACE_SECTION_RE = re.compile(r"face (?:search|recognition)", re.IGNORECASE)
_PAID_RE = re.compile(r"\(paid\)|\bpaid\b|\bsubscription\b|\bpremium\b|\bpricing\b|\$\d", re.IGNORECASE)
_REG_RE = re.compile(
    r"\bregistration\b|\bsign[- ]?up\b|\bregister\b|\blog ?in with\b|\bapi[- ]key\b"
    r"|\baccount required\b|\brequires? (?:an )?account\b|\bauthori[sz]ation required\b",
    re.IGNORECASE,
)
_DEAD_RE = re.compile(
    r"\b(?:no longer (?:works?|available|supported|maintained)|discontinued|shut ?down"
    r"|is dead|deprecated|not working)\b",
    re.IGNORECASE,
)


def infer_input_types(category: str, subcategory: str | None, description: str, name: str) -> list[str]:
    found: set[str] = set()
    section = category + (" / " + subcategory if subcategory else "")
    for rx, types in _SECTION_RULES_C:
        if rx.search(category) or (subcategory and rx.search(subcategory)) or rx.search(section):
            found.update(types)
    text = f"{name} {description}"
    for rx, types in _DESC_RULES_C:
        if rx.search(text):
            found.update(types)
    return [t for t in ENTITY_TYPES if t in found]


def infer_flags(category: str, subcategory: str | None, description: str, name: str,
                markers: list[str]) -> list[str]:
    flags: set[str] = set()
    section = category + " / " + (subcategory or "")
    text = f"{name} {description}"
    if "dead" in markers or _DEAD_RE.search(description):
        flags.add("dead")
    if _LEAK_RE.search(text) or _LEAK_NAME_RE.search(name):
        flags.add("leak-db")
    if category.lower() == "passwords" or _CRED_RE.search(text):
        # credential cracking / default-credential lists / shared logins: never suggested.
        flags.add("credentials")
    if _FACE_SECTION_RE.search(section) or _FACE_RE.search(text):
        flags.add("face-recognition")
    if _PAID_RE.search(description):
        flags.add("paid")
    if _REG_RE.search(description):
        flags.add("registration")
    return sorted(flags)


# --------------------------------------------------------------------------- README structure
def _parse_toc(lines: list[str]) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    """Return (top_anchor -> category, sub_anchor -> (category, subcategory))."""
    top: dict[str, str] = {}
    sub: dict[str, tuple[str, str]] = {}
    in_toc = False
    current: str | None = None
    for line in lines:
        if not in_toc:
            if _HEADING_RE.match(line) and "table of contents" in line.lower():
                in_toc = True
            continue
        if _HEADING_RE.match(line):
            break
        m = _TOC_RE.match(line)
        if not m:
            continue
        indent, title, anchor = m.groups()
        title = clean_text(title, MAX_HEADING)
        anchor = anchor.lower()
        if len(indent.expandtabs(4)) == 0:
            current = title
            top.setdefault(anchor, title)
        elif current is not None:
            sub.setdefault(anchor, (current, title))
    return top, sub


def _split_heading(text: str) -> tuple[str | None, str]:
    """``[](#a)Title`` or ``[Title](#a)`` → (anchor, title)."""
    m = _ANCHOR_LINK_RE.search(text)
    if not m:
        return None, clean_text(text, MAX_HEADING)
    rest = (text[: m.start()] + text[m.end():]).strip()
    title = rest or m.group(1)
    return m.group(2).lower(), clean_text(title, MAX_HEADING)


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", s.lower())


def _join_rows(lines: list[str]) -> list[tuple[int, str]]:
    """Return (line_no, text) with wrapped table rows joined onto their first line."""
    out: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.lstrip().startswith("|") and not line.rstrip().endswith("|"):
            j = i + 1
            joined = line.rstrip()
            while (j < len(lines) and j - i <= MAX_CONTINUATION_LINES and lines[j].strip()
                   and not lines[j].lstrip().startswith(("|", "#"))):
                joined += " " + lines[j].strip()
                j += 1
                if joined.endswith("|"):
                    break
            out.append((i + 1, joined))
            i = j
            continue
        out.append((i + 1, line))
        i += 1
    return out


def _parse_row(row: str) -> tuple[list[str], str, str, str] | None:
    """Parse a table row → (markers, name, url, description) or None."""
    body = row.strip()
    if not body.startswith("|") or _SEP_RE.match(body):
        return None
    body = body[1:]
    body = body.removesuffix("|")
    cells = body.split("|")
    first = cells[0]
    m = _LINK_RE.search(first)
    if not m:
        return None
    prefix = first[: m.start()]
    markers = [label for emoji, label in MARKERS.items() if emoji in prefix]
    name = clean_text(re.sub(r"[*_`]+", "", m.group(1)), MAX_NAME)
    url = safe_url(m.group(2))
    if not name or url is None:
        return None
    desc = "|".join(cells[1:]) if len(cells) > 1 else ""
    trailing = first[m.end():].strip()
    if trailing:
        desc = (trailing + " " + desc).strip()
    return markers, name, url, clean_text(desc, MAX_DESC)


# --------------------------------------------------------------------------- ids
def _unique_id(name: str, url: str, category: str, used: set[str]) -> str:
    base = slugify(name) or slugify(_host(url).replace(".", "-")) or "item"
    host = slugify(_host(url).split(":")[0].replace(".", "-"), 40)
    candidates = [
        base,
        f"{base}-{host}" if host and host not in base else None,
        f"{base}-{slugify(category, 30)}",
        f"{base}-{hashlib.sha256((url + category).encode()).hexdigest()[:8]}",
    ]
    for cand in candidates:
        if cand and cand not in used:
            used.add(cand)
            return cand
    n = 2
    while f"{base}-{n}" in used:
        n += 1
    used.add(f"{base}-{n}")
    return f"{base}-{n}"


# --------------------------------------------------------------------------- main parse
def parse_readme(text: str) -> tuple[list[dict], dict]:
    """Parse README text → (items, report). ``report`` counts skipped/malformed rows."""
    if len(text.encode("utf-8", "replace")) > MAX_README_BYTES:
        raise ValueError("README exceeds size limit")
    lines = text.splitlines()
    toc_top, toc_sub = _parse_toc(lines)
    top_by_title = {_norm(t): t for t in toc_top.values()}

    items: list[dict] = []
    used: set[str] = set()
    report = {"rows": 0, "skipped_rows": 0, "skipped_examples": [], "unknown_headings": 0}
    category: str | None = None
    stack: list[tuple[int, str]] = []   # sub-heading stack below the current category

    for lineno, line in _join_rows(lines):
        hm = _HEADING_RE.match(line)
        if hm:
            level = len(hm.group(1))
            anchor, title = _split_heading(hm.group(2))
            if anchor and anchor in toc_top:
                category, stack = toc_top[anchor], []
            elif anchor and anchor in toc_sub:
                category, sub_title = toc_sub[anchor]
                stack = [(level, title or sub_title)]
            elif anchor and _norm(title) in top_by_title:
                category, stack = top_by_title[_norm(title)], []
            elif category is not None:
                report["unknown_headings"] += 1
                while stack and stack[-1][0] >= level:
                    stack.pop()
                stack.append((level, title))
            continue
        if category is None or not line.lstrip().startswith("|"):
            continue
        stripped = line.strip()
        if _SEP_RE.match(stripped) or re.match(r"^\|\s*(link|name)\s*\|", stripped, re.IGNORECASE):
            continue
        report["rows"] += 1
        parsed = _parse_row(line)
        if parsed is None:
            report["skipped_rows"] += 1
            if len(report["skipped_examples"]) < 20:
                report["skipped_examples"].append(lineno)
            continue
        if len(items) >= MAX_ITEMS:
            raise ValueError("too many items")
        markers, name, url, desc = parsed
        subcategory = " / ".join(t for _, t in stack) or None
        kind = classify_kind(url, markers)
        repo = github_repo(url) if kind == "github" else None
        item = {
            "id": _unique_id(name, url, category, used),
            "name": name,
            "url": url,
            "description": desc,
            "category": category,
            "subcategory": subcategory,
            "input_types": infer_input_types(category, subcategory, desc, name),
            "kind": kind,
            "github": {"repo": repo} if repo else None,
            "flags": infer_flags(category, subcategory, desc, name, markers),
            "integration": None,
            "markers": markers,
            "line": lineno,
        }
        items.append(item)
    return items, report


def build_catalog(text: str, *, commit: str = "unknown", parsed_at: str | None = None) -> dict:
    items, report = parse_readme(text)
    if not re.fullmatch(r"[0-9a-f]{7,40}|unknown", commit):
        raise ValueError("commit must be a hex SHA or 'unknown'")
    return {
        "source": {
            "repo": SOURCE_REPO,
            "url": f"https://github.com/{SOURCE_REPO}",
            "commit": commit,
            "license": SOURCE_LICENSE,
            "readme_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "parsed_at": parsed_at or _dt.datetime.now(_dt.UTC).replace(microsecond=0).isoformat(),
            "notice": "Item names, URLs and descriptions are derived from the cipher387 README "
                      "(GPL-3.0). See NOTICE.md. Descriptions are untrusted upstream text.",
        },
        "parse_report": report,
        "items": items,
    }


def read_readme(path: str | Path) -> str:
    p = Path(path)
    if p.stat().st_size > MAX_README_BYTES:
        raise ValueError("README exceeds size limit")
    return p.read_bytes().decode("utf-8", "replace")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Parse the cipher387 README into catalog JSON")
    ap.add_argument("readme")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--commit", default="unknown")
    args = ap.parse_args(argv)
    cat = build_catalog(read_readme(args.readme), commit=args.commit)
    Path(args.output).write_text(json.dumps(cat, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    r = cat["parse_report"]
    print(f"items={len(cat['items'])} rows={r['rows']} skipped={r['skipped_rows']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
