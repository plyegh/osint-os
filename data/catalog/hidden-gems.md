# Hidden gems in cipher387/osint_stuff_tool_collection

Scouted 2026-12-09 by role ④ from upstream commit `bc0d81924d67`. Machine-readable twin: `hidden-gems.json` (applied to `catalog.json` as flag `hidden-gem` + `integration` for `module`/`tool` recommendations).

## Method

1. Parse the README (1,964 items), take the 385 GitHub-hosted ones, enrich 326 via the GitHub search API (59 repos are deleted/renamed/unsearchable).
2. Filter: not archived, not a fork, pushed since 2025-06-09 (18 months), OSI licence (no-licence repos rejected), not flagged `leak-db` / `face-recognition` / `credentials` / `dead` → 159 rows.
3. Prefer lesser-known (< ~1.5k stars) or obscure categories; reproducible install (Kali package, PyPI wheel, release binary); passive by nature; useful for infra → person → media work.
4. For each shortlisted tool: read README/pyproject/requirements/go.mod (raw.githubusercontent, never executed), check the PyPI latest release and its wheel SHA-256, query OSV for that version and its direct deps (Go: every go.mod requirement), and grep the wheel for `shell=True`, `os.system`, `eval/exec`, `pickle`, `yaml.load`, `subprocess`, `verify=False`, phone-home/update checks.
5. Score: total = 2*usefulness(0-5, infra>person>media weighting applied when rating) + maintenance(0-3) + 1.5*security(0-3) + footprint(0-2).

Not counted as hidden (already wrapped/packaged or famous): Maigret, theHarvester, subfinder, sherlock, amass, dnsx, exiftool, gitxray, gitleaks, sn0int, yt-dlp, gallery-dl, BBOT, SpiderFoot.

## Ranked list

| # | Tool | Rec. | Inputs | Licence | ★ / last push | Install (pinned) | Score |
|---|---|---|---|---|---|---|---|
| 1 | [overpy](https://github.com/DinoTools/python-overpy) | **module** | geo | MIT | 266 / 2026-11-02 | Kali `python3-overpy` 0.7-1 | 17.5 |
| 2 | [robofinder](https://github.com/Spix0r/robofinder) | **module** | domain, url | MIT | 282 / 2026-06-13 | PyPI `robofinder==0.2.2` | 16.5 |
| 3 | [favihunter](https://github.com/eremit4/favihunter) | **module** | url, domain | MIT | 257 / 2026-08-14 | PyPI `favihunter==1.4.0` | 16.5 |
| 4 | [ExifRead](https://github.com/ianare/exif-py) | **module** | image, file | BSD-3-Clause | 978 / 2026-06-10 | Kali `python3-exif` 3.0.0-1 | 16.5 |
| 5 | [hashtray](https://github.com/balestek/hashtray) | **module** | email, username | GPL-3.0 | 87 / 2026-01-11 | PyPI `hashtray==0.1.1` | 13.0 |
| 6 | [openSquat](https://github.com/atenreiro/opensquat) | **tool** | keyword, organization, domain | GPL-3.0 | 993 / 2026-10-27 | PyPI `opensquat==2.3.1` | 16.0 |
| 7 | [Carbon14](https://github.com/Lazza/Carbon14) | **tool** | url | GPL-3.0 | 131 / 2026-10-26 | PyPI `Carbon14==1.0.0` | 14.5 |
| 8 | [hachoir](https://github.com/vstinner/hachoir) | **tool** | file, image | GPL-2.0 | 673 / 2026-11-16 | Kali `hachoir` 3.1.0+dfsg-6 | 14.0 |
| 9 | [alterx](https://github.com/projectdiscovery/alterx) | **tool** | domain | MIT | 1033 / 2026-12-07 | GitHub release (pin with ⑨) | 14.0 |
| 10 | [MetaDetective](https://github.com/franckferman/MetaDetective) | **tool** | file, url | AGPL-3.0 | 514 / 2026-10-27 | PyPI `MetaDetective==2.0.6` | 14.0 |
| 11 | [gitcolombo](https://github.com/soxoj/gitcolombo) | **tool** | username, url, email | MIT | 103 / 2026-08-30 | PyPI `gitcolombo==0.3.0` | 11.5 |
| 12 | [youtube-comment-downloader](https://github.com/egbertbouman/youtube-comment-downloader) | **link** | url | MIT | 1282 / 2026-10-15 | PyPI `youtube-comment-downloader==0.1.84` | 13.5 |
| 13 | [chat-downloader](https://github.com/xenova/chat-downloader) | **link** | url | MIT | 1202 / 2025-11-05 | PyPI `chat-downloader==0.2.8` | 12.0 |
| 14 | [marple](https://github.com/soxoj/marple) | **link** | username, person | MIT | 335 / 2026-11-25 | — | 10.5 |
| 15 | [udon / gogetcrawl / xurlfind3r](https://github.com/dhn/udon) | **link** | domain, url | BSD-3-Clause / MIT / MIT | 181 / 2026-01-12 / 2026-10-22 / 2026-12-07 | — | 8.0 |

### 1. overpy — `module` → `{"module": "media.overpass", "planned": true}`
* **Repo:** https://github.com/DinoTools/python-overpy
* **What:** Small, dependency-free Python client for the OpenStreetMap Overpass API (query nodes/ways/relations around coordinates or inside a bbox).
* **Why it's a gem:** Backbone for geolocation verification ("which bus stops / churches / pylons are within 300 m of this point"); the catalog files it under 'old but still working' - it is actually maintained and Kali-packaged.
* **Nature:** passive (third-party Overpass API, not the target)
* **Install:** route=kali; package=python3-overpy; version=0.7-1; PyPI fallback overpy==0.7 (wheel sha256 cc888c9dcdf9076e667b435909f57e028845c4a1133b6a6f3528284a304516c3)
* **OSV:** clean (0.7)
* **Security notes:** zero runtime deps, no subprocess / Overpass QL is built from user input - module must build queries from validated floats only, never raw strings / respect overpass-api.de usage policy (rate-limit, UA)

### 2. robofinder — `module` → `{"module": "infra.robots_history", "planned": true}`
* **Repo:** https://github.com/Spix0r/robofinder
* **What:** Pulls every archived version of a site's robots.txt from the Wayback Machine CDX API and lists all paths ever disallowed.
* **Why it's a gem:** Historical robots.txt is a classic 'forgotten paths' pivot (old admin panels, staging dirs) that few toolkits automate; it never touches the target.
* **Nature:** passive (web.archive.org only)
* **Install:** route=pypi; package=robofinder; version=0.2.2; wheel_sha256=8623021d2fcfee0aa87712d58794df01f6d50c08c4e8d9508a971bacbd0adc81; deps=requests, validators (lock requests>=2.34.2; repo requirements.txt pins 2.32.3 which has CVE-2024-47081 - do not use it)
* **OSV:** clean (0.2.2; latest requests/validators clean)
* **Security notes:** ~420 LOC, no subprocess/eval/pickle / robots URL is interpolated into the CDX query string without URL-encoding (low risk; native module should encode) / repo requirements.txt pins requests==2.32.3 (CVE-2024-47081); PyPI metadata is unpinned, lock with hashes

### 3. favihunter — `module` → `{"module": "infra.favicon_hash", "planned": true}`
* **Repo:** https://github.com/eremit4/favihunter
* **What:** Fetches a site's favicon, computes the Shodan-style mmh3 hash plus MD5/SHA256 and emits ready-made pivot queries for Shodan, FOFA, ZoomEye, Censys, Criminal IP, Netlas, etc.
* **Why it's a gem:** Favicon-hash pivoting finds origin servers behind CDNs and sibling infrastructure; one request, no API keys needed to build the queries.
* **Nature:** direct (one GET of the favicon/HTML of the target), rest is local
* **Install:** route=pypi; package=favihunter; version=1.4.0; wheel_sha256=60afb7f1dbccaca34668b5a71224d9468607e3f713006381aff2d556aa31b492; deps=mmh3==5.2.1, favicon==0.7.0, PyYAML==6.0.3, colorama==0.4.6, requests~=2.34.2, packaging>=26.2 (all OSV-clean)
* **OSV:** clean (self and pinned deps)
* **Security notes:** no subprocess/eval/pickle seen / depends on 'favicon' 0.7.0 (2019-era, unmaintained but OSV-clean) / native module needs only mmh3 (C ext, wheels available) + engine httpx

### 4. ExifRead — `module` → `{"module": "media.exif", "planned": true}`
* **Repo:** https://github.com/ianare/exif-py
* **What:** Pure-Python EXIF/IFD reader for JPEG, TIFF, HEIC, WebP, PNG (no native code, no deps).
* **Why it's a gem:** Lets the media module read GPS/camera/timestamp EXIF in-process without spawning exiftool for every file - smaller attack surface (no Perl) and Kali-packaged.
* **Nature:** offline (local files)
* **Install:** route=kali; package=python3-exif; version=3.0.0-1; PyPI fallback ExifRead==3.5.1 (wheel sha256 e5426ce2857423ad401e575ea9d159dc97449dc041fb6e61b35109caea72c311)
* **OSV:** clean (3.0.0 and 3.5.1)
* **Security notes:** parses untrusted binaries: run in the engine's sandboxed worker with file-size and time limits / Kali ships 3.0.0; PyPI 3.5.1 adds HEIC/WebP fixes - consider the pinned wheel if HEIC matters

### 5. hashtray — `module` → `{"module": "person.gravatar", "planned": true}`
* **Repo:** https://github.com/balestek/hashtray
* **What:** Gravatar OSINT: email -> public Gravatar profile (names, linked accounts, avatars); and reverse: Gravatar hash/username -> recover the email by hashing name permutations against common providers.
* **Why it's a gem:** Gravatar is a quiet but high-yield person pivot (email <-> display name <-> linked accounts) and the reverse-hash trick is rarely implemented elsewhere.
* **Nature:** passive (gravatar.com public JSON; permutation hashing is local)
* **Install:** route=pypi; package=hashtray; version=0.1.1; wheel_sha256=df4cca28597b49bb5b060915fc4ca49d33e7c116e2104951d28df4eb5626f908; deps=httpx, rich, scrapling[fetchers], tldextract, tqdm, unidecode
* **OSV:** clean (0.1.1)
* **Security notes:** 0.1.1 depends on scrapling[fetchers] (stealth browser/anti-bot stack: Playwright/Camoufox) - large footprint and ToS-evasion tooling; do NOT ship the package / the useful logic is ~100 lines: md5/sha256(email) -> https://gravatar.com/<hash>.json; reimplement natively with httpx

### 6. openSquat — `tool` → `{"tool": "opensquat", "planned": true}`
* **Repo:** https://github.com/atenreiro/opensquat
* **What:** Matches keywords/brands against the daily newly-registered-domains feed using typosquat, homoglyph and confusable detection; optional DNS validation, crt.sh, VirusTotal and phishing-feed checks.
* **Why it's a gem:** Brand/phishing monitoring from a free NRD feed - a capability subfinder/amass do not cover; keyword-driven, so it fits 'organization'/'keyword' pivots.
* **Nature:** passive by default (feed download from feeds.opensquat.com); --port-check and DNS validation are direct, must stay off by default
* **Install:** route=pypi; package=opensquat; version=2.3.1; wheel_sha256=24254491d869919ca04e5ffb57fe8aab1fdbcd1b1a9ac8f24399e33fee1c38f7; deps=confusable_homoglyphs, homoglyphs, colorama, requests>=2.33, beautifulsoup4, dnspython>=2.6.1, urllib3>=2.6.3 (latest all OSV-clean)
* **OSV:** clean
* **Security notes:** unconditional update check to feeds.opensquat.com/latest_version.txt at the end of every run (phone-home: leaks usage + IP) - run through the engine's proxy/Tor profile or patch out in a wrapper / optional API mode needs an opensquat.com API key (keep in libsecret) / port_check module is active; wrapper must not expose it

### 7. Carbon14 — `tool` → `{"tool": "carbon14", "planned": true}`
* **Repo:** https://github.com/Lazza/Carbon14
* **What:** Estimates when a web page was really published by collecting Last-Modified headers of every image it embeds (by Andrea Lazzarotto).
* **Why it's a gem:** Cheap, clever dating technique for fact-checking and disinformation work; nothing comparable is packaged anywhere.
* **Nature:** direct (fetches the page and its images)
* **Install:** route=pypi; package=Carbon14; version=1.0.0; wheel_sha256=e38d25d3aeb5a53e073e75a5cc2d26fe75422d90a5ab26705c4e1dab5604f286; deps=colorama, cssselect, lxml (lock >=6.2.1; lxml 6.0.2 has GHSA-vfmq-68hx-4jfw), pytz, requests, tzlocal
* **OSV:** clean (self); lock lxml>=6.2.1
* **Security notes:** ~200 LOC, no subprocess/eval / contacts the target and every image host: run only under the direct gate / via proxy

### 8. hachoir — `tool` → `{"tool": "hachoir", "planned": true}`
* **Repo:** https://github.com/vstinner/hachoir
* **What:** Pure-Python binary parser and metadata extractor (hachoir-metadata) for 100+ formats: video, audio, archives, Office, executables.
* **Why it's a gem:** Covers containers that EXIF tools ignore (MKV/AVI/ASF/WAV/RIFF, ZIP/CAB, EXE, OLE) - useful for media provenance and document triage; maintained by a CPython core dev.
* **Nature:** offline (local files)
* **Install:** route=kali; package=hachoir; version=3.1.0+dfsg-6; PyPI fallback hachoir==3.4.0 (wheel sha256 042708fd1364ba6629d8516430a2c424b4b115e449e331dd431e5e4bd87d1001)
* **OSV:** clean (3.1.0 and 3.4.0)
* **Security notes:** large parser surface (60k LOC) over untrusted input: sandbox + timeouts / dynamic __import__ only for its own parser registry

### 9. alterx — `tool` → `{"tool": "alterx", "planned": true}`
* **Repo:** https://github.com/projectdiscovery/alterx
* **What:** Pattern-based subdomain permutation generator (DSL like {{word}}-{{sub}}.{{suffix}}) that turns known subdomains into high-probability candidates.
* **Why it's a gem:** Pairs with dnsx (already wrapped) to find subdomains no passive source has indexed; generation itself is offline.
* **Nature:** offline generation; resolving candidates (dnsx) is direct DNS and belongs behind --active
* **Install:** route=github-release; version=to be pinned by ⑨ (release page not reachable from the scouting sandbox); notes=go.mod requires go 1.26.10; verify asset against the published checksums file and record SHA-256 in tools.lock
* **OSV:** direct deps clean; indirect go.opentelemetry.io/otel v1.33.0 has GO-2026-6975 (baggage-parsing memory amplification, fixed 1.47.0) - not reachable from the CLI path, but ask upstream/rebuild
* **Security notes:** ProjectDiscovery CLIs run an update check by default - set -duc/-disable-update-check in the wrapper / otel indirect dep advisory (see OSV)

### 10. MetaDetective — `tool` → `{"tool": "metadetective", "planned": true}`
* **Repo:** https://github.com/franckferman/MetaDetective
* **What:** Bulk metadata triage of a directory (authors, software, GPS, e-mails, hostnames, creation dates) with de-duplicated summaries; optional scraping of a site's public documents.
* **Why it's a gem:** Turns exiftool output for hundreds of downloaded documents into an investigator-friendly summary (who wrote what, with which software) - FOCA-style without Windows.
* **Nature:** offline for local dirs; --scraping mode is direct
* **Install:** route=pypi; package=MetaDetective; version=2.0.6; wheel_sha256=aa7efb077d26df06e2704901df1dde7bda3f5ff760bec86ebb0d209c9fb97f92; deps=none (needs exiftool, already shipped)
* **OSV:** clean
* **Security notes:** runs subprocess.run(['exiftool', file_path]) without '--': a crafted filename starting with '-' becomes an exiftool option; wrapper must pass absolute paths or patch in '--' / AGPL-3.0: fine as a separately installed program

### 11. gitcolombo — `tool` → `{"tool": "gitcolombo", "planned": true}`
* **Repo:** https://github.com/soxoj/gitcolombo
* **What:** Clones a user's/org's repositories and extracts every author/committer name-email pair and their relations from git history.
* **Why it's a gem:** Zero-dependency complement to gitxray: works on any git host and on local clones, good for linking pseudonyms to e-mails.
* **Nature:** passive (public git clones/API)
* **Install:** route=pypi; package=gitcolombo; version=0.3.0; wheel_sha256=2ba1b8e00941cf5d9ad020ea6165ed460d2c2092d6b18bbbdd6823b43a33cbbc; deps=none (needs git)
* **OSV:** clean
* **Security notes:** git_clone() runs ['git','clone',url,target] without '--': an attacker-supplied 'url' beginning with '-' is option injection (e.g. --upload-pack); wrapper must only pass validated https:// URLs / cloning untrusted repos exercises git's own CVE surface (keep git patched; clone with --no-recurse-submodules, -c core.symlinks=false)

### 12. youtube-comment-downloader — `link`
* **Repo:** https://github.com/egbertbouman/youtube-comment-downloader
* **What:** Downloads all YouTube comments of a video as JSON without an API key.
* **Why it's a gem:** Light and reliable, but yt-dlp (already wrapped) can do the same with --write-comments.
* **Nature:** passive (YouTube, not the subject)
* **Install:** route=pypi; package=youtube-comment-downloader; version=0.1.84; wheel_sha256=b3e3897758fc810c99c098781802005666fe110dfe9e78473968ce1fabb1761f; deps=dateparser, requests
* **OSV:** clean
* **Security notes:** scrapes YouTube's internal API (ToS grey zone, breaks on site changes)

### 13. chat-downloader — `link`
* **Repo:** https://github.com/xenova/chat-downloader
* **What:** Retrieves live-stream chat replays from YouTube, Twitch, Reddit and Facebook as JSON.
* **Why it's a gem:** Unique for live-stream evidence, but the PyPI release is from 2023 while the repo moved on.
* **Nature:** passive
* **Install:** route=pypi; package=chat-downloader; version=0.2.8; wheel_sha256=2d9bbddc0a85371ba44814c3686ee6e5f70c0531d1f5ecc236eae5a5bbb90465
* **OSV:** clean
* **Security notes:** PyPI 0.2.8 (2023-09) lags the repo; a VCS pin would violate tools.lock rules - revisit when a new release ships

### 14. marple — `link`
* **Repo:** https://github.com/soxoj/marple
* **What:** Collects search-engine results whose URLs contain a username/name and scores them.
* **Why it's a gem:** Neat username-in-URL heuristic, but relies on scraping Google/DDG result pages.
* **Nature:** passive but ToS-hostile search scraping
* **Install:** route=none; notes=NOT on PyPI under its own name: PyPI 'marple' is an unrelated 2018 package (PyQt/pandas/pytest deps) - dependency-confusion trap, never 'pip install marple'
* **OSV:** n/a
* **Security notes:** PyPI name collision with an unrelated package (supply-chain confusion)

### 15. udon / gogetcrawl / xurlfind3r — `link`
* **Repo:** https://github.com/dhn/udon (+ karust/gogetcrawl, hueristiq/xurlfind3r)
* **What:** Go CLIs: Google-Analytics-ID -> domains (udon); Common Crawl/Wayback URL + file download (gogetcrawl); passive URL discovery from many archives (xurlfind3r).
* **Why it's a gem:** Good ideas, but overlap waymore/gau (Kali-packaged) and their pinned Go deps carry unfixed advisories.
* **Nature:** passive
* **Install:** route=none
* **OSV:** udon: fasthttp v1.43.0 GO-2026-4950, x/net v0.38.0 (18 advisories), klauspost/compress GO-2026-6865, brotli GO-2026-6888; gogetcrawl: fasthttp v1.47.0, brotli, compress; xurlfind3r: x/net v0.47.0 (16), x/text, x/sys
* **Security notes:** decompression/HTML-parsing advisories are reachable when parsing untrusted archive responses / GA UA-IDs are deprecated (GA4), limiting udon's future value

## Also recommended (Kali-packaged, not hidden but not yet in our tool set)

* **dnstwist** (`dnstwist` 0~20250130-1, elceef/dnstwist) — typosquat/lookalike domains; not hidden (5.8k stars); LSH page fetch uses verify=False - keep --lsh off; DNS resolution of permutations is direct
* **waymore** (`waymore` 6.1-1, xnl-h4ck3r/waymore) — archived URL discovery (Wayback, Common Crawl, URLScan, OTX); passive
* **getallurls (gau)** (`getallurls` 1.0.7-0kali1, lc/gau) — passive archived URLs
* **pyWhat** (`python3-pywhat` 1.1.0-0kali1, bee-san/pyWhat) — offline identification of IOCs/wallets/keys in text

## Rejected candidates

* **chepy** (securisec/chepy) — python_requires <3.13 (Kali has 3.13), pins pyOpenSSL~=23.2 and pulls jsonpickle (unsafe deserialisation primitive)
* **mailcat** (sharsil/mailcat) — checks address existence by probing providers' signup/SMTP endpoints (account enumeration against third parties)
* **warcit** (webrecorder/warcit) — PyPI 0.4.0 from 2020, depends on unmaintained cchardet; use warcio directly
* **telegram-phone-number-checker, telegram-tracker, tosint, TgWitness** (bellingcat/telegram-phone-number-checker) — need a logged-in Telegram account / bot tokens (credential use); tosint operates on third-party bot tokens
* **GoMapEnum, onedrive_user_enum, Oh365UserFinder, geeMailUserFinder** (nodauf/GoMapEnum) — user enumeration / password spraying against third-party services
* **geowifi, haklistgen, xnLinkFinder** (GONZOsint/geowifi) — no licence file (not redistributable)
* **waybackpy** (akamhy/waybackpy) — last push 2024-02 (>18 months); Kali-packaged 3.0.6 is still usable as a library
* **metabigor** (j3ssie/metabigor) — pulls chromedp (headless Chrome) and x/net v0.57.0 with 7 advisories
* **anubis-netsec** (jonluca/Anubis) — overlaps subfinder; plain-http hackertarget call; pulls python-nmap/shodan/censys

## Upstream data issues noticed
* Row "Open Source Munitions Portal" (Maps → Military tracking) links to `eremit4/favihunter`; the
  annotator only marks rows whose name matches the gem, so it is not flagged.
* Row "ALERTX" is a typo for ProjectDiscovery **alterx**.
* 59 GitHub links no longer resolve via search (deleted, renamed or made private).

## Follow-ups for other roles
* ⑥ infra: `infra.robots_history` (Wayback CDX, passive), `infra.favicon_hash` (mmh3 + pivot URLs; one direct GET).
* ⑦ person: `person.gravatar` — native httpx re-implementation of hashtray's lookup; do not ship hashtray 0.1.1
  (scrapling[fetchers] stealth-browser dependency).
* ⑧ media: `media.overpass` (Kali `python3-overpy`), `media.exif` (Kali `python3-exif`) — parse untrusted files in
  the sandboxed worker with size/time limits.
* ⑨ packaging: tools.lock entries for opensquat 2.3.1, Carbon14 1.0.0 (lxml ≥ 6.2.1), MetaDetective 2.0.6,
  gitcolombo 0.3.0 (PyPI, `uv pip compile --generate-hashes`); alterx release asset + checksum; Kali packages
  hachoir, dnstwist, waymore, getallurls, python3-pywhat, python3-overpy, python3-exif.
* ⑩ security: record the wheel SHA-256s above and the OSV results in `docs/security/deps.lock.md`; wrapper
  requirements: opensquat phone-home update check, MetaDetective/gitcolombo missing `--` before untrusted
  arguments, ProjectDiscovery update check (`-duc`).
