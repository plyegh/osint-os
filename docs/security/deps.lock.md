# Pinned dependencies and tools: OSINT OS v0.1

Owner: role ⑩ (QA & security). Last checked: **2026-12-09** for every row below. Rules: guidelines §7.5 and CLAUDE.md rule 1.

How each row was checked on 2026-12-09:
- **Python**: `pip-audit -r <lock> --require-hashes --disable-pip --no-deps -s osv` for every lock in `installer/locks/` reported *No known vulnerabilities* for all 8 locks. Licences come from PyPI JSON metadata (`license_expression`, or the trove classifier when that is missing).
- **npm**: OSV `querybatch` for every package in `gui/package-lock.json` and `installer/locks/ai-clis/*/package-lock.json` found 0 advisories, and `npm audit --package-lock-only` found 0 vulnerabilities. Integrity is the `sha512` value in the lockfile, which `npm ci` enforces.
- **Kali packages**: version taken from the test-build manifest `osint-os-0.1.0-amd64.packages` (build `out-b2`). Advisory status is the Debian Security Tracker (`sid`) cross-check in [os-package-cves.md](os-package-cves.md). APT signatures (Kali archive key `827C8569…D5E4C5`, pinned in `os/live-build-config.lock`) are the hash source.
- **Advisory status** `clean` means no known advisory for that exact version on 2026-12-09. `see os-package-cves` means the tracker lists CVEs fixed in a newer sid version.

Hash source for every Python row: `--hash=sha256:` in the lock file, enforced by `pip --require-hashes --only-binary :all:` in `installer/stage-payload.sh`, hook `0500` and `install-tool`. The *first hash* column shows the first 16 hex digits of the first listed hash. *#h* is the number of hashes, one per wheel per platform.

## Python application lock (`installer/locks/osint-os.txt`, app venv `/opt/osint-os/venv`): 38 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| annotated-doc | 0.0.7 | 1 | `0a30ef8f5322a417…` | MIT | clean (OSV 2026-12-09) |
| annotated-types | 0.8.0 | 1 | `13b2beaad985e05e…` | MIT | clean (OSV 2026-12-09) |
| anyio | 4.16.0 | 1 | `59bb03251907983d…` | MIT | clean (OSV 2026-12-09) |
| attrs | 26.1.0 | 1 | `c647aa4a12dfbad9…` | MIT | clean (OSV 2026-12-09) |
| certifi | 2026.11.20 | 1 | `7422df25243767b9…` | Mozilla Public License 2.0 (MPL 2.0) | clean (OSV 2026-12-09) |
| cffi | 2.1.1 | 1 | `046bfc24911b3785…` | MIT-0 | clean (OSV 2026-12-09) |
| click | 8.5.1 | 1 | `8bb5376d20069503…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| cryptography | 51.0.1 | 1 | `0555f595f0c11827…` | Apache-2.0 OR BSD-3-Clause | clean (OSV 2026-12-09) |
| dnspython | 2.9.2 | 1 | `8d4d39a513e649d6…` | ISC | clean (OSV 2026-12-09) |
| fastapi | 0.166.0 | 1 | `187beb3fa5a749e0…` | MIT | clean (OSV 2026-12-09) |
| h11 | 0.16.0 | 1 | `4e35b956cf45792e…` | MIT License | clean (OSV 2026-12-09) |
| httpcore | 1.0.9 | 1 | `2d400746a40668fc…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| httpcore2 | 2.18.1 | 1 | `102fedc5041ea203…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| httpx | 0.29.0 | 1 | `6734dcf742ced6e8…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| httpx2 | 2.18.1 | 1 | `72412b3d2491b602…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| idna | 3.21 | 1 | `13c8b14853c5c336…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| jinja2 | 3.1.6 | 1 | `0137fb05990d35f1…` | BSD License | clean (OSV 2026-12-09) |
| jsonschema | 4.26.0 | 1 | `0c26707e2efad8aa…` | MIT | clean (OSV 2026-12-09) |
| jsonschema-specifications | 2025.9.1 | 1 | `98802fee3a11ee76…` | MIT | clean (OSV 2026-12-09) |
| markupsafe | 3.0.4 | 1 | `007e1ffd9bf65bb6…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| mcp | 2.3.0 | 1 | `8b147a50441cf059…` | MIT License | clean (OSV 2026-12-09) |
| mcp-types | 2.3.0 | 1 | `968efdbdaedfab06…` | MIT License | clean (OSV 2026-12-09) |
| opentelemetry-api | 1.46.1 | 1 | `070965952c8c5c5f…` | Apache-2.0 | clean (OSV 2026-12-09) |
| pycparser | 3.12 | 1 | `a076f3f489b39b43…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| pydantic | 2.14.4 | 1 | `653a2ad9f6d88585…` | MIT | clean (OSV 2026-12-09) |
| pydantic-core | 2.50.5 | 1 | `004c784d4642bd11…` | MIT | clean (OSV 2026-12-09) |
| pyjwt | 2.15.1 | 1 | `42d59d631f7768a1…` | MIT | clean (OSV 2026-12-09) |
| python-multipart | 0.0.34 | 1 | `b998ae90ca6e1e36…` | Apache-2.0 | clean (OSV 2026-12-09) |
| referencing | 0.37.0 | 1 | `381329a9f99628c9…` | MIT | clean (OSV 2026-12-09) |
| rpds-py | 2026.9.1 | 1 | `00ba2d8c7dd4ee53…` | MIT | clean (OSV 2026-12-09) |
| socksio | 1.0.0 | 1 | `95dc1f15f9b34e8d…` | MIT License | clean (OSV 2026-12-09) |
| sse-starlette | 3.7.1 | 1 | `9a8256e3e80a0fdc…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| starlette | 1.10.0 | 1 | `478c0ab3b4ced6e8…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| truststore | 0.10.5 | 1 | `30d36967ccaded5c…` | MIT | clean (OSV 2026-12-09) |
| typing-extensions | 4.16.0 | 1 | `481caa481374e813…` | PSF-2.0 | clean (OSV 2026-12-09) |
| typing-inspection | 0.4.5 | 1 | `7f16c411e7930dc7…` | MIT | clean (OSV 2026-12-09) |
| uvicorn | 0.56.0 | 1 | `060a22a20146effd…` | BSD-3-Clause | clean (OSV 2026-12-09) |

## maigret 0.6.7 closure (`installer/locks/maigret.txt`, preinstalled tool): 35 packages

68 until 0.6.0. Left out on purpose since 0.7.0 (`installer/requirements/maigret.excludes.txt`, `omitted` in `tools.lock.json`), because no search
reaches them: flask, networkx, pyvis, reportlab, html5lib, lxml, platformdirs, beautifulsoup4, soupsieve, and the 24 packages that only these
needed, pillow and ipython among them. No version changed. `maigret --web`, `--graph` and `--pdf` do not work.

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| about-time | 4.2.1 | 1 | `6a538862d33ce67d…` | MIT License | clean (OSV, KEV 2026-12-25) |
| aiodns | 4.0.4 | 1 | `c24dd605bac70a16…` | MIT | clean (OSV, KEV 2026-12-25) |
| aiohappyeyeballs | 2.7.1 | 1 | `065665c041c42a59…` | Python Software Foundation License | clean (OSV, KEV 2026-12-25) |
| aiohttp | 3.14.5 | 1 | `0133c3c3b54a0bf1…` | Apache-2.0 AND MIT | clean (OSV, KEV 2026-12-25) |
| aiohttp-socks | 0.12.0 | 1 | `3caf9f5a41646111…` | Apache-2.0 | clean (OSV, KEV 2026-12-25) |
| aiosignal | 1.4.0 | 1 | `053243f8b92b9905…` | Apache Software License | clean (OSV, KEV 2026-12-25) |
| alive-progress | 3.3.0 | 1 | `457dd2428b48dacd…` | MIT License | clean (OSV, KEV 2026-12-25) |
| attrs | 26.1.0 | 1 | `c647aa4a12dfbad9…` | MIT | clean (OSV, KEV 2026-12-25) |
| certifi | 2026.11.20 | 1 | `7422df25243767b9…` | Mozilla Public License 2.0 (MPL 2.0) | clean (OSV, KEV 2026-12-25) |
| cffi | 2.1.1 | 1 | `046bfc24911b3785…` | MIT-0 | clean (OSV, KEV 2026-12-25) |
| charset-normalizer | 3.5.3 | 1 | `00edb7682962c596…` | MIT | clean (OSV, KEV 2026-12-25) |
| colorama | 0.4.6 | 1 | `08695f5cb7ed6e05…` | BSD License | clean (OSV, KEV 2026-12-25) |
| curl-cffi | 0.17.1 | 1 | `05b60084bf2bec62…` | MIT | clean (OSV, KEV 2026-12-25) |
| frozenlist | 1.8.0 | 1 | `0325024fe97f94c4…` | Apache-2.0 | clean (OSV, KEV 2026-12-25) |
| graphemeu | 0.7.2 | 1 | `1444520f6899fd30…` | Copyright (c) 2017 The Python Packaging  | clean (OSV, KEV 2026-12-25) |
| idna | 3.21 | 1 | `13c8b14853c5c336…` | BSD-3-Clause | clean (OSV, KEV 2026-12-25) |
| jinja2 | 3.1.6 | 1 | `0137fb05990d35f1…` | BSD License | clean (OSV, KEV 2026-12-25) |
| maigret | 0.6.7 | 1 | `70ab6801f401b5de…` | MIT License | clean (OSV, KEV 2026-12-25) |
| markupsafe | 3.0.4 | 1 | `007e1ffd9bf65bb6…` | BSD-3-Clause | clean (OSV, KEV 2026-12-25) |
| multidict | 7.2.1 | 1 | `02009b402129a73e…` | Apache-2.0 | clean (OSV, KEV 2026-12-25) |
| propcache | 0.5.4 | 1 | `004e685b315646c4…` | Apache-2.0 | clean (OSV, KEV 2026-12-25) |
| pycares | 5.2.1 | 1 | `00d87ab92f8f19fc…` | MIT | clean (OSV, KEV 2026-12-25) |
| pycountry | 26.2.16 | 1 | `115c4baf7cceaa30…` | LGPL-2.1-only | clean (OSV, KEV 2026-12-25) |
| pycparser | 3.12 | 1 | `a076f3f489b39b43…` | BSD-3-Clause | clean (OSV, KEV 2026-12-25) |
| pysocks | 1.7.1 | 1 | `08e69f092cc6dbe9…` | BSD | clean (OSV, KEV 2026-12-25) |
| python-dateutil | 3.0.0 | 1 | `3c79630202e4152c…` | Apache Software License; BSD License | clean (OSV, KEV 2026-12-25) |
| python-socks | 3.2.2 | 1 | `307cca18f0b464cd…` | Apache-2.0 | clean (OSV, KEV 2026-12-25) |
| requests | 2.34.2 | 1 | `2a0d60c172f83ac6…` | Apache Software License | clean (OSV, KEV 2026-12-25) |
| six | 1.17.0 | 1 | `4721f391ed90541f…` | MIT License | clean (OSV, KEV 2026-12-25) |
| socid-extractor | 0.1.2 | 1 | `584836cf6e04ada3…` | MIT | clean (OSV, KEV 2026-12-25) |
| typing-extensions | 4.16.0 | 1 | `481caa481374e813…` | PSF-2.0 | clean (OSV, KEV 2026-12-25) |
| tzdata | 2026.6 | 1 | `0a10eec6e13ef16b…` | Apache-2.0 | clean (OSV, KEV 2026-12-25) |
| urllib3 | 2.8.0 | 1 | `0cf3cae568d36aa9…` | MIT | clean (OSV, KEV 2026-12-25) |
| xmind | 1.2.0 | 1 | `3dddc2db2cc404ad…` | MIT License | clean (OSV, KEV 2026-12-25) |
| yarl | 1.25.1 | 1 | `0136d640dfa9b052…` | Apache-2.0 | clean (OSV, KEV 2026-12-25) |

## opensquat 2.3.1 closure (on-demand, `installer/locks/opensquat.txt`): 13 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| beautifulsoup4 | 4.15.0 | 1 | `288e3ca7d54b06f2…` | MIT License | clean (OSV 2026-12-09) |
| certifi | 2026.11.20 | 1 | `7422df25243767b9…` | Mozilla Public License 2.0 (MPL 2.0) | clean (OSV 2026-12-09) |
| charset-normalizer | 3.5.3 | 1 | `00edb7682962c596…` | MIT | clean (OSV 2026-12-09) |
| colorama | 0.4.6 | 1 | `08695f5cb7ed6e05…` | BSD License | clean (OSV 2026-12-09) |
| confusable-homoglyphs | 3.3.1 | 1 | `84c92cb79dc7f55a…` | MIT License | clean (OSV 2026-12-09) |
| dnspython | 2.9.2 | 1 | `8d4d39a513e649d6…` | ISC | clean (OSV 2026-12-09) |
| homoglyphs | 2.0.4 | 1 | `18c9f235f54fd046…` | MIT License | clean (OSV 2026-12-09) |
| idna | 3.21 | 1 | `13c8b14853c5c336…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| opensquat | 2.3.1 | 1 | `0d61ff6af0122f8d…` | GPL-3.0-only | clean (OSV 2026-12-09) |
| requests | 2.34.2 | 1 | `2a0d60c172f83ac6…` | Apache Software License | clean (OSV 2026-12-09) |
| soupsieve | 4.1.4 | 1 | `03bbb16915c1e13a…` | MIT | clean (OSV 2026-12-09) |
| typing-extensions | 4.16.0 | 1 | `481caa481374e813…` | PSF-2.0 | clean (OSV 2026-12-09) |
| urllib3 | 2.8.0 | 1 | `0cf3cae568d36aa9…` | MIT | clean (OSV 2026-12-09) |

## carbon14 1.0.0 closure (on-demand, `installer/locks/carbon14.txt`): 11 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| carbon14 | 1.0.0 | 1 | `33d566b01cf373d6…` | GPL-3.0-only | clean (OSV 2026-12-09) |
| certifi | 2026.11.20 | 1 | `7422df25243767b9…` | Mozilla Public License 2.0 (MPL 2.0) | clean (OSV 2026-12-09) |
| charset-normalizer | 3.5.3 | 1 | `00edb7682962c596…` | MIT | clean (OSV 2026-12-09) |
| colorama | 0.4.6 | 1 | `08695f5cb7ed6e05…` | BSD License | clean (OSV 2026-12-09) |
| cssselect | 1.6.0 | 1 | `6df6eab9b264c0f2…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| idna | 3.21 | 1 | `13c8b14853c5c336…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| lxml | 6.2.1 | 1 | `0089840a7c503e21…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| pytz | 2026.6 | 1 | `3b0fc2727707663d…` | MIT License | clean (OSV 2026-12-09) |
| requests | 2.34.2 | 1 | `2a0d60c172f83ac6…` | Apache Software License | clean (OSV 2026-12-09) |
| tzlocal | 5.4.5 | 1 | `ba976898bad27945…` | MIT | clean (OSV 2026-12-09) |
| urllib3 | 2.8.0 | 1 | `0cf3cae568d36aa9…` | MIT | clean (OSV 2026-12-09) |

## MetaDetective 2.0.6 (on-demand, `installer/locks/metadetective.txt`): 1 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| metadetective | 2.0.6 | 1 | `55a43be0bf290d2e…` | GNU Affero General Public License v3 | clean (OSV 2026-12-09) |

## gitcolombo 0.3.0 (on-demand, `installer/locks/gitcolombo.txt`): 1 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| gitcolombo | 0.3.0 | 1 | `2ba1b8e00941cf5d…` | MIT License | clean (OSV 2026-12-09) |

## Build backend (`installer/locks/build.txt`, build host only, not shipped): 1 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| setuptools | 84.2.1 | 1 | `3ff8b3b5492a0aa6…` | MIT | clean (OSV 2026-12-09) |

## CI tooling (`installer/locks/ci.txt`, CI runners only, not shipped): 73 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| annotated-doc | 0.0.7 | 1 | `0a30ef8f5322a417…` | MIT | clean (OSV 2026-12-09) |
| annotated-types | 0.8.0 | 1 | `13b2beaad985e05e…` | MIT | clean (OSV 2026-12-09) |
| anyio | 4.16.0 | 1 | `59bb03251907983d…` | MIT | clean (OSV 2026-12-09) |
| attrs | 26.1.0 | 1 | `c647aa4a12dfbad9…` | MIT | clean (OSV 2026-12-09) |
| bandit | 1.9.4 | 1 | `b589e5de2afe70bd…` | Apache-2.0 | clean (OSV 2026-12-09) |
| boolean-py | 5.0 | 1 | `60cbc4bad0797537…` | BSD-2-Clause | clean (OSV 2026-12-09) |
| cachecontrol | 0.15.0 | 1 | `10b7ab4387355ad9…` | Apache-2.0 | clean (OSV 2026-12-09) |
| certifi | 2026.11.20 | 1 | `7422df25243767b9…` | Mozilla Public License 2.0 (MPL 2.0) | clean (OSV 2026-12-09) |
| cffi | 2.1.1 | 1 | `046bfc24911b3785…` | MIT-0 | clean (OSV 2026-12-09) |
| charset-normalizer | 3.5.3 | 1 | `00edb7682962c596…` | MIT | clean (OSV 2026-12-09) |
| click | 8.5.1 | 1 | `8bb5376d20069503…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| cryptography | 51.0.1 | 1 | `0555f595f0c11827…` | Apache-2.0 OR BSD-3-Clause | clean (OSV 2026-12-09) |
| cyclonedx-python-lib | 11.14.0 | 1 | `c0ead422aba6888b…` | Apache Software License | clean (OSV 2026-12-09) |
| defusedxml | 0.7.1 | 1 | `1bb3032db185915b…` | Python Software Foundation License | clean (OSV 2026-12-09) |
| dnspython | 2.9.2 | 1 | `8d4d39a513e649d6…` | ISC | clean (OSV 2026-12-09) |
| fastapi | 0.166.0 | 1 | `187beb3fa5a749e0…` | MIT | clean (OSV 2026-12-09) |
| filelock | 4.4.1 | 1 | `ad75cb203ffab4d7…` | MIT | clean (OSV 2026-12-09) |
| h11 | 0.16.0 | 1 | `4e35b956cf45792e…` | MIT License | clean (OSV 2026-12-09) |
| httpcore | 1.0.9 | 1 | `2d400746a40668fc…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| httpcore2 | 2.18.1 | 1 | `102fedc5041ea203…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| httpx | 0.29.0 | 1 | `6734dcf742ced6e8…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| httpx2 | 2.18.1 | 1 | `72412b3d2491b602…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| idna | 3.21 | 1 | `13c8b14853c5c336…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| iniconfig | 2.3.1 | 1 | `67f4b9c50da0dedf…` | MIT | clean (OSV 2026-12-09) |
| jinja2 | 3.1.6 | 1 | `0137fb05990d35f1…` | BSD License | clean (OSV 2026-12-09) |
| jsonschema | 4.26.0 | 1 | `0c26707e2efad8aa…` | MIT | clean (OSV 2026-12-09) |
| jsonschema-specifications | 2025.9.1 | 1 | `98802fee3a11ee76…` | MIT | clean (OSV 2026-12-09) |
| license-expression | 30.4.4 | 1 | `421788fdcadb41f0…` | Apache-2.0 | clean (OSV 2026-12-09) |
| markdown-it-py | 4.3.0 | 1 | `7aa1511a46c39138…` | MIT License | clean (OSV 2026-12-09) |
| markupsafe | 3.0.4 | 1 | `007e1ffd9bf65bb6…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| mcp | 2.3.0 | 1 | `8b147a50441cf059…` | MIT License | clean (OSV 2026-12-09) |
| mcp-types | 2.3.0 | 1 | `968efdbdaedfab06…` | MIT License | clean (OSV 2026-12-09) |
| mdurl | 0.1.2 | 1 | `84008a41e51615a4…` | MIT License | clean (OSV 2026-12-09) |
| msgpack | 1.2.4 | 1 | `0221748c30ace75f…` | Apache-2.0 | clean (OSV 2026-12-09) |
| opentelemetry-api | 1.46.1 | 1 | `070965952c8c5c5f…` | Apache-2.0 | clean (OSV 2026-12-09) |
| packageurl-python | 0.17.6 | 1 | `1252ce3a102372ca…` | MIT License | clean (OSV 2026-12-09) |
| packaging | 26.4 | 1 | `81383611a09c1bc0…` | Apache-2.0 OR BSD-2-Clause | clean (OSV 2026-12-09) |
| pip | 26.3 | 1 | `6c36ae7da8695be6…` | MIT | clean (OSV 2026-12-09) |
| pip-api | 0.0.35 | 1 | `14dea05d7b3b68f4…` | Apache Software License | clean (OSV 2026-12-09) |
| pip-audit | 2.10.1 | 1 | `1eb4565d19ebe5d4…` | Apache Software License | clean (OSV 2026-12-09) |
| pip-requirements-parser | 32.0.1 | 1 | `4659bc2a667783e7…` | MIT | clean (OSV 2026-12-09) |
| platformdirs | 4.14.10 | 1 | `07e98f10d92bf06a…` | MIT | clean (OSV 2026-12-09) |
| pluggy | 1.7.0 | 1 | `7dd7b0d8832ba3cb…` | MIT License | clean (OSV 2026-12-09) |
| py-serializable | 2.2.0 | 1 | `2cce775abc5aac12…` | Apache Software License | clean (OSV 2026-12-09) |
| pycparser | 3.12 | 1 | `a076f3f489b39b43…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| pydantic | 2.14.4 | 1 | `653a2ad9f6d88585…` | MIT | clean (OSV 2026-12-09) |
| pydantic-core | 2.50.5 | 1 | `004c784d4642bd11…` | MIT | clean (OSV 2026-12-09) |
| pygments | 2.21.0 | 1 | `2363c69b61c4a97c…` | BSD-2-Clause | clean (OSV 2026-12-09) |
| pyjwt | 2.15.1 | 1 | `42d59d631f7768a1…` | MIT | clean (OSV 2026-12-09) |
| pyparsing | 3.3.3 | 1 | `928ae7e20211f3b6…` | MIT | clean (OSV 2026-12-09) |
| pytest | 9.2.0 | 1 | `07acdcf88ec174f9…` | MIT | clean (OSV 2026-12-09) |
| pytest-asyncio | 1.5.0 | 1 | `557f255ee03cc84f…` | Apache-2.0 | clean (OSV 2026-12-09) |
| python-multipart | 0.0.34 | 1 | `b998ae90ca6e1e36…` | Apache-2.0 | clean (OSV 2026-12-09) |
| pyyaml | 6.0.4 | 1 | `070c22b6f490d6cc…` | MIT License | clean (OSV 2026-12-09) |
| referencing | 0.37.0 | 1 | `381329a9f99628c9…` | MIT | clean (OSV 2026-12-09) |
| requests | 2.34.2 | 1 | `2a0d60c172f83ac6…` | Apache Software License | clean (OSV 2026-12-09) |
| rich | 15.0.0 | 1 | `33bd4ef74232fb73…` | MIT License | clean (OSV 2026-12-09) |
| rpds-py | 2026.9.1 | 1 | `00ba2d8c7dd4ee53…` | MIT | clean (OSV 2026-12-09) |
| ruff | 0.17.6 | 1 | `0692088e6b334555…` | MIT | clean (OSV 2026-12-09) |
| socksio | 1.0.0 | 1 | `95dc1f15f9b34e8d…` | MIT License | clean (OSV 2026-12-09) |
| sortedcontainers | 2.4.0 | 1 | `25caa5a06cc30b6b…` | Apache Software License | clean (OSV 2026-12-09) |
| sse-starlette | 3.7.1 | 1 | `9a8256e3e80a0fdc…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| starlette | 1.10.0 | 1 | `478c0ab3b4ced6e8…` | BSD-3-Clause | clean (OSV 2026-12-09) |
| stevedore | 5.10.0 | 1 | `47c48dc09e759331…` | Apache-2.0 | clean (OSV 2026-12-09) |
| tomli | 2.5.0 | 1 | `069435bd5480429b…` | MIT | clean (OSV 2026-12-09) |
| tomli-w | 1.2.0 | 1 | `188306098d013b69…` | MIT License | clean (OSV 2026-12-09) |
| truststore | 0.10.5 | 1 | `30d36967ccaded5c…` | MIT | clean (OSV 2026-12-09) |
| typing-extensions | 4.16.0 | 1 | `481caa481374e813…` | PSF-2.0 | clean (OSV 2026-12-09) |
| typing-inspection | 0.4.5 | 1 | `7f16c411e7930dc7…` | MIT | clean (OSV 2026-12-09) |
| urllib3 | 2.8.0 | 1 | `0cf3cae568d36aa9…` | MIT | clean (OSV 2026-12-09) |
| uv | 0.13.13 | 1 | `126fb0b32079248b…` | MIT OR Apache-2.0 | clean (OSV 2026-12-09) |
| uvicorn | 0.56.0 | 1 | `060a22a20146effd…` | BSD-3-Clause | clean (OSV 2026-12-09) |

## External tools: `installer/tools.lock.json`

| Tool | Kind | Version | Status | Preinstalled | Pin | Licence | Advisory status |
|---|---|---|---|---|---|---|---|
| maigret | python | 0.6.7 | available | True | wheel sha256 `70ab6801f401b5de…` + lock | MIT | clean (OSV, KEV 2026-12-25) |
| opensquat | python | 2.3.1 | available | False | wheel sha256 `24254491d869919c…` + lock | GPL-3.0 | clean (OSV 2026-12-09) |
| carbon14 | python | 1.0.0 | available | False | wheel sha256 `e38d25d3aeb5a53e…` + lock | GPL-3.0 | clean (OSV 2026-12-09) |
| metadetective | python | 2.0.6 | available | False | wheel sha256 `aa7efb077d26df06…` + lock | AGPL-3.0 | clean (OSV 2026-12-09) |
| gitcolombo | python | 0.3.0 | available | False | wheel sha256 `2ba1b8e00941cf5d…` + lock | MIT | clean (OSV 2026-12-09) |
| alterx | binary | - | planned | False | none (planned) | MIT | n/a |

Shims that harden these tools: `installer/shims/{gitcolombo,metadetective,opensquat}.py`. See review finding L-9 on the gitcolombo shim.

## GUI (OSINT Studio) npm: `gui/package-lock.json`

The runtime dependencies are bundled into the committed `tools/osint_os/studio/static/`. On 2026-12-09 a rebuild from the lockfile (`vite build`) produced byte-identical output.

| Package | Version | Integrity (sha512, prefix) | Licence | Scope | Advisory status |
|---|---|---|---|---|---|
| @exodus/bytes | 1.16.0 | `IcpW84uEn3N7ETtN…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @jridgewell/resolve-uri | 3.1.3 | `lhTtjtoEArWBjism…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @jridgewell/sourcemap-codec | 1.6.0 | `T7jf+5zgsZHwNJ4l…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @jridgewell/trace-mapping | 0.3.31 | `zzNR+SdQSDJzc8jo…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @oxc-project/types | 0.161.0 | `9vJdwWhmlmA/bqyk…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-android-arm-eabi | 1.4.0 | `XvouOmCwiV6erLhn…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-android-arm64 | 1.4.0 | `Yp+iVZ3jPyljcLjH…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-darwin-arm64 | 1.4.0 | `vROGxLbehwpEJznz…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-darwin-x64 | 1.4.0 | `A12NhHpNYUBQn6zy…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-freebsd-x64 | 1.4.0 | `JQEGbCIyh3JiOZwW…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-linux-arm-gnueabihf | 1.4.0 | `uIqIOaVL+fXepn94…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-linux-arm64-gnu | 1.4.0 | `OLLIjbthXdV25tvt…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-linux-arm64-musl | 1.4.0 | `m82cq/8eVjEwNHiq…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-linux-ppc64-gnu | 1.4.0 | `PE0c4F0YSFEu8Ce0…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-linux-s390x-gnu | 1.4.0 | `dZdyz6Jopus+HPoG…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-linux-x64-gnu | 1.4.0 | `ORhO42q6+vHmpu9j…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-linux-x64-musl | 1.4.0 | `7vfFdVAExGFf2Kh9…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-openharmony-arm64 | 1.4.0 | `xR9cPk5OrPYlvVfb…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-wasm32-wasi | 1.4.0 | `Bi7qc/VJz4duyeXT…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-win32-arm64-msvc | 1.4.0 | `/MMbq8Mi+juPmbS2…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/binding-win32-x64-msvc | 1.4.0 | `5o9rlhYacTJjg6lm…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @rolldown/pluginutils | 1.1.2 | `9r1cDtD0TxNBF9lV…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @types/chai | 5.2.3 | `Mw558oeA9fFbv65/…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @types/deep-eql | 4.0.2 | `c9h9dVVMigMPc4bw…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @types/estree | 1.0.11 | `YBdNe5JcjYR0sPhJ…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @vitest/mocker | 5.1.2 | `UGc97wUIy0Ji2+9G…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| @vitest/spy | 5.1.2 | `PQl0/3+p9GaY71+M…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| assertion-error | 2.0.1 | `Izi8RQcffqCeNVgF…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| bcp-47 | 2.1.2 | `wsv86UuNFuPnVieK…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| bcp-47-match | 2.0.3 | `JtTezzbAibu8G0R9…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| chai | 6.3.0 | `XWAtwJ6OHO+tj0EK…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| cytoscape | 3.35.0 | `sMvBIXiGMnhkCaWz…` | MIT | **runtime** | clean (OSV + npm audit 2026-12-09) |
| data-urls | 8.0.0 | `JQUCCK+/CAGbGGx6…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| decimal.js | 10.6.0 | `YpgQiITW3JXGntzd…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| detect-libc | 2.1.2 | `Btj2BOOO83o3WyH5…` | Apache-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| entities | 9.0.0 | `oJFNDJg3kTPwAD1c…` | BSD-2-Clause | dev/build | clean (OSV + npm audit 2026-12-09) |
| es-module-lexer | 2.3.2 | `poHGpORABojJJucn…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| estree-walker | 3.0.3 | `7RUKfXgSMMkzt6Zu…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| expect-type | 1.4.0 | `KfYbmpRm0VbLjEvV…` | Apache-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| fdir | 6.5.0 | `tIbYtZbucOs0BRGq…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| fsevents | 2.3.3 | `5xoDfX+fL7faATna…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| html-encoding-sniffer | 7.0.0 | `UikN5yr7xsCDAq87…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| is-alphabetical | 2.0.1 | `FWyyY60MeTNyeSRp…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| is-alphanumerical | 2.0.1 | `hmbYhX/9MUMF5uh7…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| is-decimal | 2.0.1 | `AAB9hiomQs5DXWcR…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| is-potential-custom-element-name | 1.0.1 | `bCYeRA2rVibKZd+s…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| jsdom | 31.0.1 | `CbhJL8ZQg3eKswxS…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss | 1.33.0 | `WkUDrojuJs0xkgGf…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss-android-arm64 | 1.33.0 | `gEpRTalKdosp4Bb8…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss-darwin-arm64 | 1.33.0 | `Sciaz8eenNTKn9b3…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss-darwin-x64 | 1.33.0 | `Z5UPAxzrjlWNNyGy…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss-freebsd-x64 | 1.33.0 | `QQM/Ti/hQajJwCY+…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss-linux-arm-gnueabihf | 1.33.0 | `N7FVBe6iS24MlM6R…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss-linux-arm64-gnu | 1.33.0 | `j2v/itmy4HlNxlc6…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss-linux-arm64-musl | 1.33.0 | `yiO5ROMuYQgXbC60…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss-linux-x64-gnu | 1.33.0 | `ar+Ju7LmcN0Jo4Fp…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss-linux-x64-musl | 1.33.0 | `RYiYbkokw0trfKqq…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss-win32-arm64-msvc | 1.33.0 | `1K+MPfLSFVpphzpd…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lightningcss-win32-x64-msvc | 1.33.0 | `OlEICDx/Xl0FqSp4…` | MPL-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| lru-cache | 11.5.4 | `B8nJCTi8JuSaDBg0…` | BlueOak-1.0.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| magic-string | 1.4.5 | `oLLC2+YvQUfAa+vx…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| nanoid | 3.3.20 | `uKdg2G3GNCKQn9by…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| napi-windows-process-start-time | 0.1.0 | `zHxhzKsIFu3elch3…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| obug | 3.0.0 | `5vvB5+W7ePv+p3uq…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| parse5 | 8.1.1 | `EcR/6WDcU7b2N3vQ…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| parse5-parser-stream | 8.1.1 | `hMcVbbUJcQmP8rUR…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| picocolors | 1.1.1 | `xceH2snhtb5M9liq…` | ISC | dev/build | clean (OSV + npm audit 2026-12-09) |
| picomatch | 4.0.7 | `qcJu88Q2IWqJsDD5…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| postcss | 8.5.34 | `P1Qzj0XXZjMda74C…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| punycode | 2.3.1 | `vYt7UD1U9Wg6138s…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| react | 19.3.1 | `QNhWdt7nrgVWWQG5…` | MIT | **runtime** | clean (OSV + npm audit 2026-12-09) |
| react-dom | 19.3.1 | `Y0bARz53lhEC1NMC…` | MIT | **runtime** | clean (OSV + npm audit 2026-12-09) |
| rolldown | 1.4.0 | `Ta8smLdthVphb6Zm…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| saxes | 6.0.0 | `xAg7SOnEhrm5zI3p…` | ISC | dev/build | clean (OSV + npm audit 2026-12-09) |
| scheduler | 0.28.0 | `juorfCmIkIw8tT+p…` | MIT | **runtime** | clean (OSV + npm audit 2026-12-09) |
| source-map-js | 1.3.0 | `pdUVfIWcK0kCgK83…` | BSD-3-Clause | dev/build | clean (OSV + npm audit 2026-12-09) |
| std-env | 4.3.0 | `OtU/EgQ1kIm5KwqQ…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| tinybench | 6.2.5 | `b/8GRMdnY4cqkfCL…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| tinyexec | 1.5.1 | `ncVVchJeBcLMSNzA…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| tinyglobby | 0.2.17 | `wXR/dYpcqKmfWpEd…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| tldts | 7.6.6 | `adv1gIMp9hXM1LDU…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| tldts-core | 7.6.6 | `WcgEuYSUY9eVtmGx…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| tough-cookie | 6.1.0 | `FTxc8u8Kl2tz0Lat…` | BSD-3-Clause | dev/build | clean (OSV + npm audit 2026-12-09) |
| tr46 | 7.0.0 | `BcDSDW+SIGWVOns1…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| undici | 8.14.1 | `mZ8eZekRw1Cv94xA…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| vite | 8.4.2 | `d4dCHvfwICKgIMhj…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| vitest | 5.1.2 | `VIa2wXV208WraXUb…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| w3c-xmlserializer | 6.0.0 | `4Nsy8K5Tr6SPDH9j…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| webidl-conversions | 8.0.1 | `BMhLD/Sw+GbJC21C…` | BSD-2-Clause | dev/build | clean (OSV + npm audit 2026-12-09) |
| whatwg-mimetype | 5.0.0 | `sXcNcHOC51uPGF0P…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| whatwg-url | 17.3.1 | `PjZzw+QY5MEyuQkR…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| why-is-node-running | 3.2.1 | `Tb2FUhB4vUsGQlfS…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |
| xml-name-validator | 5.0.0 | `EvGK8EJ3DhaHfbRl…` | Apache-2.0 | dev/build | clean (OSV + npm audit 2026-12-09) |
| xmlchars | 2.2.0 | `JZnDKK8B0RCDw84F…` | MIT | dev/build | clean (OSV + npm audit 2026-12-09) |

## AI CLIs: `installer/locks/ai-clis/*/package-lock.json`

Installed on demand by `/usr/lib/osint-os/ai/install-cli`, using `npm ci --ignore-scripts` against the public registry. They run as `osint-ai`.

| Package | Version | Integrity (sha512, prefix) | Licence | Platform | Advisory status |
|---|---|---|---|---|---|
| @anthropic-ai/claude-code | 2.1.337 | `JuH7xI6IzMtpOGbl…` | SEE LICENSE IN README.md | any/any | clean (OSV + npm audit 2026-12-09) |
| @anthropic-ai/claude-code-darwin-arm64 | 2.1.337 | `7cFftiaL0zheWdlM…` | SEE LICENSE IN LICENSE.md | darwin/arm64 | clean (OSV + npm audit 2026-12-09) |
| @anthropic-ai/claude-code-darwin-x64 | 2.1.337 | `J3yNExF9wP3Ob78H…` | SEE LICENSE IN LICENSE.md | darwin/x64 | clean (OSV + npm audit 2026-12-09) |
| @anthropic-ai/claude-code-linux-arm64 | 2.1.337 | `qsDicYqT3y0KDVh2…` | SEE LICENSE IN LICENSE.md | linux/arm64 | clean (OSV + npm audit 2026-12-09) |
| @anthropic-ai/claude-code-linux-arm64-musl | 2.1.337 | `o+DE9MeaUxNdWUtb…` | SEE LICENSE IN LICENSE.md | linux/arm64 | clean (OSV + npm audit 2026-12-09) |
| @anthropic-ai/claude-code-linux-x64 | 2.1.337 | `Wce/AADPVSsX4txV…` | SEE LICENSE IN LICENSE.md | linux/x64 | clean (OSV + npm audit 2026-12-09) |
| @anthropic-ai/claude-code-linux-x64-musl | 2.1.337 | `5eD3uvDWaLQHKFiF…` | SEE LICENSE IN LICENSE.md | linux/x64 | clean (OSV + npm audit 2026-12-09) |
| @anthropic-ai/claude-code-win32-arm64 | 2.1.337 | `oTUESPT8saSqeMsG…` | SEE LICENSE IN LICENSE.md | win32/arm64 | clean (OSV + npm audit 2026-12-09) |
| @anthropic-ai/claude-code-win32-x64 | 2.1.337 | `UL6I9L06tdtIB0hU…` | SEE LICENSE IN LICENSE.md | win32/x64 | clean (OSV + npm audit 2026-12-09) |
| @openai/codex | 0.175.0 | `sKjmKQxqx9+m5pQG…` | Apache-2.0 | any/any | clean (OSV + npm audit 2026-12-09) |
| @openai/codex-darwin-arm64 | 0.175.0-darwin-arm64 | `+v4q0Nr+JAyyqrJG…` | Apache-2.0 | darwin/arm64 | clean (OSV + npm audit 2026-12-09) |
| @openai/codex-darwin-x64 | 0.175.0-darwin-x64 | `u/qlP419Xjey2dNC…` | Apache-2.0 | darwin/x64 | clean (OSV + npm audit 2026-12-09) |
| @openai/codex-linux-arm64 | 0.175.0-linux-arm64 | `R92W06UmBMX8NaLn…` | Apache-2.0 | linux/arm64 | clean (OSV + npm audit 2026-12-09) |
| @openai/codex-linux-x64 | 0.175.0-linux-x64 | `Kl0Q6Kb+1/bNJn9p…` | Apache-2.0 | linux/x64 | clean (OSV + npm audit 2026-12-09) |
| @openai/codex-win32-arm64 | 0.175.0-win32-arm64 | `W7DPRnh7X9w35jKT…` | Apache-2.0 | win32/arm64 | clean (OSV + npm audit 2026-12-09) |
| @openai/codex-win32-x64 | 0.175.0-win32-x64 | `m5YCGmkfS6hGCmeu…` | Apache-2.0 | win32/x64 | clean (OSV + npm audit 2026-12-09) |

## Kali-packaged tools and security-relevant packages: `os/kali-config/variant-osint/package-lists/osint.list.chroot`

Version is from the test-build manifest. The hash source is APT (signed `InRelease` → `Packages` → `.deb` sha256). *Fixable* is the number of CVEs that Debian `sid` has fixed in a newer version than ours (see [os-package-cves.md](os-package-cves.md)).

| Package | Version (image) | Licence | Fixable CVEs (sid) | Status |
|---|---|---|---|---|
| kali-linux-core | 2026.4.4 | see /usr/share/doc/*/copyright | 0 | metapackage/fonts |
| kali-desktop-live | 2026.4.4 | see /usr/share/doc/*/copyright | 0 | metapackage/fonts |
| kali-desktop-xfce | 2026.4.4 | see /usr/share/doc/*/copyright | 0 | metapackage/fonts |
| nftables | 1.1.7-3 | GPL-2.0 | 0 | clean (tracker) |
| apparmor | 5.0.2-6 | GPL-2.0 | 0 | clean (tracker) |
| apparmor-utils | 5.0.2-6 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| apparmor-profiles | 5.0.2-6 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| bubblewrap | 0.13.1-1 | LGPL-2.0+ | 0 | clean (tracker) |
| libpam-pwquality | 1.4.5-5+b3 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| lynis | 3.1.7-1 | GPL-3.0 | 0 | clean (tracker) |
| debsecan | 0.4.20.2 | GPL-2.0 | 0 | clean (tracker) |
| libsecret-tools | 0.21.8.2-2 | LGPL-2.1 | 0 | clean (tracker) |
| gnome-keyring | 51.1-3 | GPL-2.0/LGPL-2.0 | 0 | clean (tracker) |
| mat2 | 0.15.0-1.1 | LGPL-3.0 | 0 | clean (tracker) |
| keepassxc | 2.8.0+dfsg1-1 | GPL-2.0/3.0 | 0 | clean (tracker) |
| tor | 0.4.9.16-1 | BSD-3-Clause | 0 | clean (tracker) |
| torsocks | 2.5.0-6 | GPL-2.0 | 0 | clean (tracker) |
| python3 | 3.14.8-1 | PSF-2.0 | 6 | **6 fixable**, see os-package-cves |
| python3-venv | 3.14.8-1 | see /usr/share/doc/*/copyright | 6 | **6 fixable**, see os-package-cves |
| python3-gi | 3.58.1-1+b1 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| gir1.2-gtk-3.0 | 3.24.52-3 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| gir1.2-webkit2-4.1 | 2.52.6-1 | LGPL-2.1/BSD | 261 | **261 fixable**, see os-package-cves |
| zenity | 4.2.2-1 | LGPL-2.1 | 0 | clean (tracker) |
| sqlite3 | 3.54.1-2 | public domain | 0 | clean (tracker) |
| jq | 1.8.2-1 | MIT | 0 | clean (tracker) |
| firefox-esr | 153.8.0esr-2 | MPL-2.0 | 103 | **103 fixable**, see os-package-cves |
| theharvester | 4.11.1-0kali2 | GPL-2.0 | 0 | clean (tracker) |
| subfinder | 2.17.0-0kali1 | MIT | 0 | clean (tracker) |
| dnsx | 1.3.1-0kali1 | MIT | 0 | clean (tracker) |
| dnsrecon | 1.6.3-1 | GPL-2.0 | 0 | clean (tracker) |
| ~~amass~~ (removed 2026-12-22) | 5.1.3-0kali1 | Apache-2.0 | 0 | not shipped: `amass enum` starts an unauthenticated engine on :4000 (CLAUDE.md rule 5) |
| libimage-exiftool-perl | 13.55+dfsg-1 | Artistic/GPL | 0 | clean (tracker) |
| poppler-utils | 26.11.0-3 | GPL-2.0 | 15 open, 0 fixable | see "Text extraction (0.3.0)" |
| tesseract-ocr | 5.5.4-1 | Apache-2.0 | 0 | clean (tracker; all 16 entries resolved) |
| tesseract-ocr-eng, -kor (+ -osd); -cym until 0.7.0; more languages: see 0.8.0 | 1:4.1.0-2 | Apache-2.0 | 0 | data only, clean (tracker) |
| ffmpeg (was already in the image through yt-dlp; now listed explicitly) | see os-package-cves | LGPL/GPL | see os-package-cves | used by media.ocr with a fixed demuxer and decoder |
| yt-dlp | 2026.11.23-1 | Unlicense | 0 | clean (tracker) |
| gallery-dl | 1.32.21-1 | GPL-2.0 | 0 | clean (tracker) |
| gitxray | 1.0.20-0kali1 | AGPL-3.0 | 0 | clean (tracker) |
| gitleaks | 8.26.0-1+b1 | MIT | 0 | clean (tracker) |
| sn0int | 0.26.1-0kali1+b1 | GPL-3.0 | 0 | clean (tracker) |
| python3-shodan | 1.31.0-3 | MIT | 0 | clean (tracker) |
| whois | 5.6.6 | GPL-2.0 | 0 | clean (tracker) |
| bind9-dnsutils | 1:9.20.31-1 | MPL-2.0 | 0 | clean (tracker) |
| waymore | 6.1-1 | MIT | 0 | clean (tracker) |
| fonts-inter-variable | 4.1+ds1-4 | see /usr/share/doc/*/copyright | 0 | metapackage/fonts |
| fonts-noto-cjk | 1:20240730+repack1-1 | see /usr/share/doc/*/copyright | 0 | metapackage/fonts |
| fonts-noto-core | 20201225-6 | see /usr/share/doc/*/copyright | 0 | metapackage/fonts |
| sherlock | 0.16.0-3 | MIT | 0 | clean (tracker) |
| libwebkit2gtk-4.1-0 | 2.52.6-1 | see /usr/share/doc/*/copyright | 261 | **261 fixable**, see os-package-cves |
| linux-image-amd64 | 7.2.15-1kali1 | see /usr/share/doc/*/copyright | 2826 | **2826 fixable**, see os-package-cves |
| sudo | 1.9.17p2-11 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| openssl | 3.6.5-2 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| pipewire | 1.6.12-1 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |

Notes:
- The test-build manifest still contains `sherlock` (0.16.0-3), although commit e2480a1 removed it from the package list. The manifest therefore predates the current list, so re-check after the next build.
- `torbrowser-launcher` was removed on 2026-12-20 (it downloaded an unpinned Tor Browser at runtime, review finding L-12).
- `nodejs`/`npm` are not in the image, so `install-cli` cannot work offline. If a user runs `apt install npm`, the npm version they get is not pinned (review finding I-4).
- Base image for CI: `docker.io/kalilinux/kali-rolling@sha256:007d88a0…` (index digest, `.github/workflows/build-iso.yml`). Upstream live-build-config: commit `adb2e389…` (`os/live-build-config.lock`).

### Text extraction (0.3.0): poppler-utils, tesseract, ffmpeg

Checked 2026-12-23 against the Debian tracker (sid), OSV, CISA KEV and EPSS. No KEV entry. No open
entry has a fixed version, so nothing blocks under the release-gate policy. Open in poppler 26.11.0-3:

| CVE | Where | EPSS | Reachable through `pdftotext`? |
|---|---|---|---|
| CVE-2026-131842 | `pdfdetach` path traversal | 0.003 | no, `pdfdetach` is never run |
| CVE-2026-131846, -93653 | Splash renderer (overflow, DoS) | 0.002, 0.001 | not expected, pdftotext uses the text output device |
| CVE-2026-131847 | NSS signing, use after free | 0.001 | not expected, no signing |
| CVE-2019-9543, -9545 | JBIG2 recursion (low) | 0.033, 0.017 | possibly, crash of a sandboxed process |
| the other 9 (e.g. CVE-2017-2820, 2026-131844) | marked "unimportant" by Debian | up to 0.044 | not assessed one by one |

This judgement comes from the advisory texts, not from a code audit. Therefore every one of these
programs runs in the bubblewrap sandbox without network, sees only the one input file under a
constant name, and has a time and output limit. ffmpeg is told the demuxer and decoder (PNG or
JPEG only), so a crafted file cannot select another parser.

## Data pins (signed data packs, `installer/datapack/sources.json`, added 2026-12-22)
Data only (no code is executed). Bump a pin only in a reviewed PR after reading the upstream diff.

| Input | Pin | sha256 | Notes |
|---|---|---|---|
| maigret site DB `maigret/resources/data.json` | soxoj/maigret `d4bccd95ab9a97b78dfc85afbf0da1ad07d64d61` | `77e1d11afbd765fda8851753723bbd8b1ba1814d3720d9a37331864ea84bcfc2` (10,080,916 B) | `db_meta.json` `18ea43da…827e`, min_maigret_version 0.5.0; loads with the pinned maigret 0.6.7 |
| cipher387 `README.md` | `cf75a41891871203c041b4766729f31529e3326e` | `27e6034ccc83a6e7890709729905bb9a8e3d3d771f43a617839725423088d72f` (392,202 B) | GPL-3.0; parsed only by our catalog parser |
| Data-pack signing key | not yet created (user action) | — | `osint-update --data` refuses every pack until `/usr/share/osint-os/keys/datapack.gpg` ships; record the fingerprint here |

P1 batch (v0.2.0) added no packages or Python dependencies. Newly wrapped Kali tools were checked on 2026-12-22 (OSV/GHSA, Debian tracker, CISA KEV catalog 2026.12.18): yt-dlp 2026.11.23-1 (all 12 advisories fixed in ≤ 2026.07.04), gallery-dl 1.32.21-1, gitxray 1.0.20-0kali1, dnsrecon 1.6.3-1, waymore 6.1-1, python3-shodan 1.31.0-3 (the module uses the REST API, not the CLI): none open, none in KEV. sudo in the image is 1.9.17p2-12 (CVE-2025-32463 KEV / CVE-2025-32462 fixed in 1.9.17p1).


## 0.4.0: Hangul input (Kali packages, checked 2026-12-23)
Debian tracker, CISA KEV and OSV. Hashes come from the signed Kali index at build time.

| Package | Version | CVE check | Reason |
|---|---|---|---|
| fcitx5, fcitx5-data, fcitx5-modules, libfcitx5core7, libfcitx5config6, libfcitx5utils2 | 5.1.25-2 | CVE-2021-37311 fixed in 5.0.9-1 | input method |
| fcitx5-hangul | 5.1.11-1 | clean | Hangul engine |
| fcitx5-frontend-gtk3, -gtk4, libfcitx5gclient2 | 5.1.8-2 | clean | GTK programs |
| libhangul1 / libhangul-data | 0.2.0-1+b2 / 0.2.0-1 | CVE-2026-108063 open: crash from a crafted Hanja dictionary, "unimportant", not in KEV | engine library; dictionaries only from the package |
| libxcb-imdkit1 | 1.0.11-1 | clean | dependency |
| libxcb-ewmh2 | 0.4.2-1+b2 | clean | dependency |
| plasma-wayland-protocols | 1.23.0-1 | clean in tracker and KEV, OSV not queried | dependency |

New data, no code: the list of top-level domains in `core/_tlds.py`, from Debian `publicsuffix` 20261007.0728-1 (MPL-2.0).
Removed in 0.4.0: about 140 packages (HARDENING.md), `person.sherlock`, `infra.subfinder`.

## 0.6.0: outlines of the Map page (data only)
Natural Earth 1:110m, public domain, from https://github.com/nvkelso/natural-earth-vector at v5.1.2, commit
`f1890d9f152c896d250a77557a5751a93d494776`. `gui/scripts/make_world.py` checks both hashes, then writes `gui/src/map/world.json`
(51040 bytes, sha256 `4d76c9045a7c71450f4883b42889d6dceb7774cdd2e0fc0306ff93892fc51bca`). Only that file is shipped; the program loads nothing from outside.

| Input | sha256 |
|---|---|
| `geojson/ne_110m_land.geojson` | `9e0729ee253ca7d7a5c4ae9395fb1902264c5377c52e224d13dd85010e2835d9` |
| `geojson/ne_110m_admin_0_boundary_lines_land.geojson` | `d42479fd79552cca4eec7f85fcdca717a790d29ff06be7676f1af0568c6d3f7c` |

0.6.0 added no Python or npm package.

## 0.8.0: codes and signatures in pictures, more languages for text recognition (checked 2026-12-25)
OSV by version, Debian tracker, CISA KEV catalog 2026.12.23, EPSS of 2026-12-24. No KEV entry for any of them. All hashes of a version stand in the
lock (`installer/locks/osint-codes.txt`, `osint-c2pa.txt`); these are the two files that are shipped. Both publishers sign on PyPI (trusted publishing).

| Tool (own venv) | Package | Wheel | sha256 |
|---|---|---|---|
| osint-codes | zxing-cpp 3.2.2, Apache-2.0 | cp312-abi3 manylinux_2_28 x86_64, 1.1 MB | `740147d018fabcbe586a5ab12c15de705f978d9f125137c4b49666334275facb` |
| | | aarch64, 1.0 MB | `eebc2d793d90f0a50d9d2c8a5a706acda725d5f7eb6ff9c4620a9dee55de0a18` |
| osint-c2pa | c2pa-python 0.39.2, MIT or Apache-2.0 | manylinux_2_28 x86_64, 9.6 MB | `b0d9fb91e7629b471af1adace2e6b1ae755a03cdabb53e984b81c24594f6971f` |
| | | aarch64, 8.9 MB | `3e25a6bb232a3a936b36a7029d933fbaf44b8434cef5920990a73d8e99d25be8` |

- zxing-cpp: no advisory for the PyPI package or the C++ repository, none in the Debian tracker. The C++ library is compiled into the wheel.
- c2pa-python: no advisory. The wheel contains the Rust crate c2pa 0.92.9 (no advisory for the crate). The 137 other crate versions that the
  x86_64 library names were asked one by one; crates that leave no path in the file are not covered. Two answers:
  `rsa` 0.9.10, CVE-2023-49092 (Marvin, CVSS 5.9, EPSS 0.008, fixed in 0.10.0): the timing of operations with a *private* key; we only verify and have
  none. `chrono` 0.4.46, RUSTSEC-2026-0543: unmaintained, no vulnerability. Neither is High, so nothing blocks. Take the next c2pa-python that has rsa 0.10.
- Left out: `requests`, `certifi`, `toml`, `cryptography`. `import c2pa` and reading a file load none of them; only its command `download-artifacts` does,
  which is not linked (`installer/requirements/osint-c2pa.excludes.txt`).
- The Rust library contains an HTTP client. It is switched off in the settings of our program, and the sandbox has no network.
- Data inside the app: the C2PA trust lists (c2pa-org/conformance-public at commit b61d41392d10, CC-BY-4.0; SHA-256 in `modules/media/c2pa_trust/source.json`) and
  the English and Korean word lists for wallet recovery phrases (out of the wheel mnemonic 0.21, MIT, sha256 `72dc9de16ec5ef47287237b9b6943da11647a03fe7cf1f139fc3d7c4a7439288`;
  the program in it is not used). No advisory for mnemonic in OSV, the Debian tracker or KEV.
- Installed: osint-codes 2.1 MB, osint-c2pa 25 MB (`du`, amd64).

| Kali package | sha256 (signed Kali index) | CVE |
|---|---|---|
| tesseract-ocr-jpn 1:4.1.0-2 | `394069ca0c797566a85e19c667f8d79a47e1a501c8ce535e675aebeafcbdd110` | data only, clean |
| tesseract-ocr-chi-sim 1:4.1.0-2 | `035f20a3e317343c1b88f6db546225eda9b5857078729c009662e0b3e0fb5d57` | data only, clean |
| tesseract-ocr-chi-tra 1:4.1.0-2 | `b4b08ba6e2b90cf1b6b472ae770a1dea26c03f003183862440e535f74cb7d45d` | data only, clean |
| tesseract-ocr-rus 1:4.1.0-2 | `115f30363bacd85ba48f1e4d038f3d942e6d2afe271198ea3204bbf67ab2d3f1` | data only, clean |
| tesseract-ocr-ukr 1:4.1.0-2 | `fb4f49c5866bf0d4ded9682f5a9fef484969f08ea399272d3d78fc8626e6af5d` | data only, clean |
| tesseract-ocr-ara 1:4.1.0-2 | `31a6f57b04f92cfc17e2e3434ab48ae88e4f261e95c6dd6c649984ef7029f6fb` | data only, clean |

The program itself is 5.5.4-1. CVE-2026-119338 (double free on Arabic and Hebrew pages, only with the PAGE XML output, which we do not use) is fixed in
exactly this version, as are CVE-2026-119339 to -119341. An update from 0.7.0 takes the six files from the bundle (`installer/update/migrations/0.8.0/debs.txt`).

## 0.9.0: Ghostscript leaves the image (checked 2026-12-26)

No package or library was added. `ghostscript`, `libgs10`, `libgs10-common`, `libgs-common`, `libspectre1` and `libijs-0.35` are removed.

| Name | Version | Source | Advisories |
|---|---|---|---|
| osint-no-ghostscript | 1 | empty package, built in the image by `/usr/lib/osint-os/drop-ghostscript`, no files | none (no upstream, no code) |
