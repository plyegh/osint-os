# Pinned dependencies and tools: OSINT OS 2.0.0

Owner: role ⑩ (QA & security). Last checked: **2026-12-27** for every row of the tables below; the dated sections at the end say when they were
checked, the last ones on 2026-12-29. 2.0.0 adds and changes no pin since 1.7.0. Rules: guidelines §7.5 and CLAUDE.md rule 1.

How each row was checked on 2026-12-27 (OSV, CISA KEV 2026.12.23, EPSS of 2026-12-26):
- **Python**: `installer/audit-locks.sh` for every lock: `pip-audit` with PyPI and OSV by package name, and `audit-git.py`, OSV by Git repository. The
  second way finds advisories that the first does not know. `beautifulsoup4`, `sortedcontainers` and `stevedore` name no GitHub repository on PyPI and
  were asked by name only.
- **npm**: `npm audit --package-lock-only` and OSV by name for all three lock files, OSV by Git repository. Integrity is the `sha512` value in the
  lock file, which `npm ci` enforces.
- **Kali packages**: versions from the package list of the 0.9.0 image (amd64, 1,259 packages). Advisory status: Debian Security Tracker (`sid`), see
  [os-package-cves.md](os-package-cves.md). APT signatures (Kali archive key `827C8569…D5E4C5`, pinned in `os/live-build-config.lock`) are the hash
  source.
- `clean` means: no known advisory for exactly this version on that day. For Kali packages, `clean (tracker)`: sid has no fix that we do not have; entries
  without a fix are in [os-package-cves.md](os-package-cves.md).

Hash source for every Python row: `--hash=sha256:` in the lock file, enforced by `pip --require-hashes --only-binary :all:` in `installer/stage-payload.sh`,
hook `0500`, `install-tool` and the update bundle. *First sha256*: the first 16 hex digits of the first listed hash. *#h*: the number of hashes, one per file.

## Python application lock (`installer/locks/osint-os.txt`, app venv `/opt/osint-os/venv`): 37 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| annotated-doc | 0.0.7 | 2 | `0a30ef8f5322a417…` | MIT | clean (2026-12-27) |
| annotated-types | 0.8.0 | 2 | `13b2beaad985e05e…` | MIT | clean (2026-12-27) |
| anyio | 4.16.0 | 2 | `59bb03251907983d…` | MIT | clean (2026-12-27) |
| attrs | 26.1.0 | 2 | `c647aa4a12dfbad9…` | MIT | clean (2026-12-27) |
| certifi | 2026.11.20 | 2 | `7422df25243767b9…` | Mozilla Public License 2.0 (MPL 2.0) | clean (2026-12-27) |
| cffi | 2.1.1 | 100 | `046bfc24911b3785…` | MIT-0 | clean (2026-12-27) |
| click | 8.5.1 | 2 | `8bb5376d20069503…` | BSD-3-Clause | clean (2026-12-27) |
| cryptography | 51.0.1 | 62 | `0555f595f0c11827…` | Apache-2.0 OR BSD-3-Clause | clean (2026-12-27) |
| dnspython | 2.9.2 | 2 | `8d4d39a513e649d6…` | ISC | clean (2026-12-27) |
| fastapi | 0.166.0 | 2 | `187beb3fa5a749e0…` | MIT | clean (2026-12-27) |
| h11 | 0.16.0 | 2 | `4e35b956cf45792e…` | MIT License | clean (2026-12-27) |
| httpcore | 1.0.9 | 2 | `2d400746a40668fc…` | BSD-3-Clause | clean (2026-12-27) |
| httpcore2 | 2.18.2 | 2 | `a794e9d7aecebfa8…` | BSD-3-Clause | clean (2026-12-27) |
| httpx | 0.29.0 | 2 | `6734dcf742ced6e8…` | BSD-3-Clause | CVE-2026-142228, -142229, no fix yet: see 1.0.0 |
| httpx2 | 2.18.2 | 2 | `2efbda213d2f2d3d…` | BSD-3-Clause | clean (2026-12-27) |
| idna | 3.21 | 2 | `13c8b14853c5c336…` | BSD-3-Clause | clean (2026-12-27) |
| jinja2 | 3.1.6 | 2 | `0137fb05990d35f1…` | BSD License | clean (2026-12-27) |
| jsonschema | 4.26.0 | 2 | `0c26707e2efad8aa…` | MIT | clean (2026-12-27) |
| jsonschema-specifications | 2025.9.1 | 2 | `98802fee3a11ee76…` | MIT | clean (2026-12-27) |
| markupsafe | 3.0.4 | 151 | `007e1ffd9bf65bb6…` | BSD-3-Clause | clean (2026-12-27) |
| mcp | 2.3.0 | 2 | `8b147a50441cf059…` | MIT License | clean (2026-12-27) |
| mcp-types | 2.3.0 | 2 | `968efdbdaedfab06…` | MIT License | clean (2026-12-27) |
| opentelemetry-api | 1.46.1 | 2 | `070965952c8c5c5f…` | Apache-2.0 | clean (2026-12-27) |
| pycparser | 3.12 | 2 | `a076f3f489b39b43…` | BSD-3-Clause | clean (2026-12-27) |
| pydantic | 2.14.4 | 2 | `653a2ad9f6d88585…` | MIT | clean (2026-12-27) |
| pydantic-core | 2.50.5 | 140 | `004c784d4642bd11…` | MIT | clean (2026-12-27) |
| pyjwt | 2.15.1 | 2 | `42d59d631f7768a1…` | MIT | clean (2026-12-27) |
| python-multipart | 0.0.37 | 2 | `d5b93904aa435d76…` | Apache-2.0 | clean (2026-12-27) |
| referencing | 0.37.0 | 2 | `381329a9f99628c9…` | MIT | clean (2026-12-27) |
| rpds-py | 2026.9.1 | 128 | `00ba2d8c7dd4ee53…` | MIT | clean (2026-12-27) |
| socksio | 1.0.0 | 2 | `95dc1f15f9b34e8d…` | MIT License | clean (2026-12-27) |
| sse-starlette | 3.7.1 | 2 | `9a8256e3e80a0fdc…` | BSD-3-Clause | clean (2026-12-27) |
| starlette | 1.11.2 | 2 | `1b1fea89bb142be4…` | BSD-3-Clause | clean (2026-12-27) |
| truststore | 0.10.5 | 2 | `30d36967ccaded5c…` | MIT | clean (2026-12-27) |
| typing-extensions | 4.16.0 | 2 | `481caa481374e813…` | PSF-2.0 | clean (2026-12-27) |
| typing-inspection | 0.4.5 | 2 | `7f16c411e7930dc7…` | MIT | clean (2026-12-27) |
| uvicorn | 0.56.0 | 2 | `060a22a20146effd…` | BSD-3-Clause | clean (2026-12-27) |

## maigret 0.6.7 closure (`installer/locks/maigret.txt`, preinstalled tool): 35 packages

68 until 0.6.0. Left out on purpose since 0.7.0 (`installer/requirements/maigret.excludes.txt`, `omitted` in `tools.lock.json`), because no search
reaches them: flask, networkx, pyvis, reportlab, html5lib, lxml, platformdirs, beautifulsoup4, soupsieve, and the 24 packages that only these
needed, pillow and ipython among them. No version changed. `maigret --web`, `--graph` and `--pdf` do not work.

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| about-time | 4.2.1 | 2 | `6a538862d33ce67d…` | MIT License | clean (2026-12-27) |
| aiodns | 4.0.4 | 2 | `c24dd605bac70a16…` | MIT | clean (2026-12-27) |
| aiohappyeyeballs | 2.7.1 | 2 | `065665c041c42a59…` | Python Software Foundation License | clean (2026-12-27) |
| aiohttp | 3.14.5 | 161 | `0133c3c3b54a0bf1…` | Apache-2.0 AND MIT | clean (2026-12-27) |
| aiohttp-socks | 0.12.0 | 2 | `3caf9f5a41646111…` | Apache-2.0 | clean (2026-12-27) |
| aiosignal | 1.4.0 | 2 | `053243f8b92b9905…` | Apache Software License | clean (2026-12-27) |
| alive-progress | 3.3.0 | 2 | `457dd2428b48dacd…` | MIT License | clean (2026-12-27) |
| attrs | 26.1.0 | 2 | `c647aa4a12dfbad9…` | MIT | clean (2026-12-27) |
| certifi | 2026.11.20 | 2 | `7422df25243767b9…` | Mozilla Public License 2.0 (MPL 2.0) | clean (2026-12-27) |
| cffi | 2.1.1 | 100 | `046bfc24911b3785…` | MIT-0 | clean (2026-12-27) |
| charset-normalizer | 3.5.3 | 172 | `00edb7682962c596…` | MIT | clean (2026-12-27) |
| colorama | 0.4.6 | 2 | `08695f5cb7ed6e05…` | BSD License | clean (2026-12-27) |
| curl-cffi | 0.17.1 | 31 | `05b60084bf2bec62…` | MIT | clean (2026-12-27) |
| frozenlist | 1.8.0 | 130 | `0325024fe97f94c4…` | Apache-2.0 | clean (2026-12-27) |
| graphemeu | 0.7.2 | 2 | `1444520f6899fd30…` | Copyright (c) 2017 The Python Packaging | clean (2026-12-27) |
| idna | 3.21 | 2 | `13c8b14853c5c336…` | BSD-3-Clause | clean (2026-12-27) |
| jinja2 | 3.1.6 | 2 | `0137fb05990d35f1…` | BSD License | clean (2026-12-27) |
| maigret | 0.6.7 | 2 | `70ab6801f401b5de…` | MIT License | clean (2026-12-27) |
| markupsafe | 3.0.4 | 151 | `007e1ffd9bf65bb6…` | BSD-3-Clause | clean (2026-12-27) |
| multidict | 7.2.1 | 151 | `02009b402129a73e…` | Apache-2.0 | clean (2026-12-27) |
| propcache | 0.5.4 | 138 | `004e685b315646c4…` | Apache-2.0 | clean (2026-12-27) |
| pycares | 5.2.1 | 99 | `00d87ab92f8f19fc…` | MIT | clean (2026-12-27) |
| pycountry | 26.2.16 | 2 | `115c4baf7cceaa30…` | LGPL-2.1-only | clean (2026-12-27) |
| pycparser | 3.12 | 2 | `a076f3f489b39b43…` | BSD-3-Clause | clean (2026-12-27) |
| pysocks | 1.7.1 | 3 | `08e69f092cc6dbe9…` | BSD | clean (2026-12-27) |
| python-dateutil | 3.0.0 | 2 | `3c79630202e4152c…` | Apache Software License; BSD License | clean (2026-12-27) |
| python-socks | 3.2.2 | 2 | `307cca18f0b464cd…` | Apache-2.0 | clean (2026-12-27) |
| requests | 2.34.2 | 2 | `2a0d60c172f83ac6…` | Apache Software License | clean (2026-12-27) |
| six | 1.17.0 | 2 | `4721f391ed90541f…` | MIT License | clean (2026-12-27) |
| socid-extractor | 0.1.2 | 2 | `584836cf6e04ada3…` | MIT | clean (2026-12-27) |
| typing-extensions | 4.16.0 | 2 | `481caa481374e813…` | PSF-2.0 | clean (2026-12-27) |
| tzdata | 2026.6 | 2 | `0a10eec6e13ef16b…` | Apache-2.0 | clean (2026-12-27) |
| urllib3 | 2.8.0 | 2 | `0cf3cae568d36aa9…` | MIT | clean (2026-12-27) |
| xmind | 1.2.0 | 2 | `3dddc2db2cc404ad…` | MIT License | clean (2026-12-27) |
| yarl | 1.25.1 | 138 | `0136d640dfa9b052…` | Apache-2.0 | clean (2026-12-27) |

## opensquat 2.3.1 closure (on-demand, `installer/locks/opensquat.txt`): 13 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| beautifulsoup4 | 4.15.0 | 2 | `288e3ca7d54b06f2…` | MIT License | clean (2026-12-27) |
| certifi | 2026.11.20 | 2 | `7422df25243767b9…` | Mozilla Public License 2.0 (MPL 2.0) | clean (2026-12-27) |
| charset-normalizer | 3.5.3 | 172 | `00edb7682962c596…` | MIT | clean (2026-12-27) |
| colorama | 0.4.6 | 2 | `08695f5cb7ed6e05…` | BSD License | clean (2026-12-27) |
| confusable-homoglyphs | 3.3.1 | 2 | `84c92cb79dc7f55a…` | MIT License | clean (2026-12-27) |
| dnspython | 2.9.2 | 2 | `8d4d39a513e649d6…` | ISC | clean (2026-12-27) |
| homoglyphs | 2.0.4 | 2 | `18c9f235f54fd046…` | MIT License | clean (2026-12-27) |
| idna | 3.21 | 2 | `13c8b14853c5c336…` | BSD-3-Clause | clean (2026-12-27) |
| opensquat | 2.3.1 | 2 | `0d61ff6af0122f8d…` | GPL-3.0-only | clean (2026-12-27) |
| requests | 2.34.2 | 2 | `2a0d60c172f83ac6…` | Apache Software License | clean (2026-12-27) |
| soupsieve | 4.1.4 | 2 | `03bbb16915c1e13a…` | MIT | clean (2026-12-27) |
| typing-extensions | 4.16.0 | 2 | `481caa481374e813…` | PSF-2.0 | clean (2026-12-27) |
| urllib3 | 2.8.0 | 2 | `0cf3cae568d36aa9…` | MIT | clean (2026-12-27) |

## carbon14 1.0.0 closure (on-demand, `installer/locks/carbon14.txt`): 11 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| carbon14 | 1.0.0 | 2 | `33d566b01cf373d6…` | GPL-3.0-only | clean (2026-12-27) |
| certifi | 2026.11.20 | 2 | `7422df25243767b9…` | Mozilla Public License 2.0 (MPL 2.0) | clean (2026-12-27) |
| charset-normalizer | 3.5.3 | 172 | `00edb7682962c596…` | MIT | clean (2026-12-27) |
| colorama | 0.4.6 | 2 | `08695f5cb7ed6e05…` | BSD License | clean (2026-12-27) |
| cssselect | 1.6.0 | 2 | `6df6eab9b264c0f2…` | BSD-3-Clause | clean (2026-12-27) |
| idna | 3.21 | 2 | `13c8b14853c5c336…` | BSD-3-Clause | clean (2026-12-27) |
| lxml | 6.2.1 | 164 | `0089840a7c503e21…` | BSD-3-Clause | clean (2026-12-27) |
| pytz | 2026.6 | 2 | `3b0fc2727707663d…` | MIT License | clean (2026-12-27) |
| requests | 2.34.2 | 2 | `2a0d60c172f83ac6…` | Apache Software License | clean (2026-12-27) |
| tzlocal | 5.4.5 | 2 | `ba976898bad27945…` | MIT | clean (2026-12-27) |
| urllib3 | 2.8.0 | 2 | `0cf3cae568d36aa9…` | MIT | clean (2026-12-27) |

## MetaDetective 2.0.6 (on-demand, `installer/locks/metadetective.txt`): 1 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| metadetective | 2.0.6 | 2 | `55a43be0bf290d2e…` | GNU Affero General Public License v3 | clean (2026-12-27) |

## gitcolombo 0.3.0 (on-demand, `installer/locks/gitcolombo.txt`): 1 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| gitcolombo | 0.3.0 | 2 | `2ba1b8e00941cf5d…` | MIT License | clean (2026-12-27) |

## Build backend (`installer/locks/build.txt`, build host only, not shipped): 1 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| setuptools | 84.2.1 | 2 | `3ff8b3b5492a0aa6…` | MIT | CVE-2026-145817, no fix yet: see 1.0.0 |

## CI tooling (`installer/locks/ci.txt`, CI runners only, not shipped): 72 packages

| Package | Version | #h | First sha256 | Licence | Advisory status |
|---|---|---|---|---|---|
| annotated-doc | 0.0.7 | 2 | `0a30ef8f5322a417…` | MIT | clean (2026-12-27) |
| annotated-types | 0.8.0 | 2 | `13b2beaad985e05e…` | MIT | clean (2026-12-27) |
| anyio | 4.16.0 | 2 | `59bb03251907983d…` | MIT | clean (2026-12-27) |
| attrs | 26.1.0 | 2 | `c647aa4a12dfbad9…` | MIT | clean (2026-12-27) |
| bandit | 1.9.4 | 2 | `b589e5de2afe70bd…` | Apache-2.0 | clean (2026-12-27) |
| boolean-py | 5.0 | 2 | `60cbc4bad0797537…` | BSD-2-Clause | clean (2026-12-27) |
| cachecontrol | 0.15.0 | 2 | `10b7ab4387355ad9…` | Apache-2.0 | clean (2026-12-27) |
| certifi | 2026.11.20 | 2 | `7422df25243767b9…` | Mozilla Public License 2.0 (MPL 2.0) | clean (2026-12-27) |
| cffi | 2.1.1 | 100 | `046bfc24911b3785…` | MIT-0 | clean (2026-12-27) |
| charset-normalizer | 3.5.3 | 172 | `00edb7682962c596…` | MIT | clean (2026-12-27) |
| click | 8.5.1 | 2 | `8bb5376d20069503…` | BSD-3-Clause | clean (2026-12-27) |
| cryptography | 51.0.1 | 62 | `0555f595f0c11827…` | Apache-2.0 OR BSD-3-Clause | clean (2026-12-27) |
| cyclonedx-python-lib | 11.14.0 | 2 | `c0ead422aba6888b…` | Apache Software License | clean (2026-12-27) |
| defusedxml | 0.7.1 | 2 | `1bb3032db185915b…` | Python Software Foundation License | clean (2026-12-27) |
| dnspython | 2.9.2 | 2 | `8d4d39a513e649d6…` | ISC | clean (2026-12-27) |
| fastapi | 0.166.0 | 2 | `187beb3fa5a749e0…` | MIT | clean (2026-12-27) |
| filelock | 4.4.1 | 2 | `ad75cb203ffab4d7…` | MIT | clean (2026-12-27) |
| h11 | 0.16.0 | 2 | `4e35b956cf45792e…` | MIT License | clean (2026-12-27) |
| httpcore | 1.0.9 | 2 | `2d400746a40668fc…` | BSD-3-Clause | clean (2026-12-27) |
| httpcore2 | 2.18.2 | 2 | `a794e9d7aecebfa8…` | BSD-3-Clause | clean (2026-12-27) |
| httpx | 0.29.0 | 2 | `6734dcf742ced6e8…` | BSD-3-Clause | CVE-2026-142228, -142229, no fix yet: see 1.0.0 |
| httpx2 | 2.18.2 | 2 | `2efbda213d2f2d3d…` | BSD-3-Clause | clean (2026-12-27) |
| idna | 3.21 | 2 | `13c8b14853c5c336…` | BSD-3-Clause | clean (2026-12-27) |
| iniconfig | 2.3.1 | 2 | `67f4b9c50da0dedf…` | MIT | clean (2026-12-27) |
| jinja2 | 3.1.6 | 2 | `0137fb05990d35f1…` | BSD License | clean (2026-12-27) |
| jsonschema | 4.26.0 | 2 | `0c26707e2efad8aa…` | MIT | clean (2026-12-27) |
| jsonschema-specifications | 2025.9.1 | 2 | `98802fee3a11ee76…` | MIT | clean (2026-12-27) |
| license-expression | 30.4.4 | 2 | `421788fdcadb41f0…` | Apache-2.0 | clean (2026-12-27) |
| markdown-it-py | 4.3.0 | 2 | `7aa1511a46c39138…` | MIT License | clean (2026-12-27) |
| markupsafe | 3.0.4 | 151 | `007e1ffd9bf65bb6…` | BSD-3-Clause | clean (2026-12-27) |
| mcp | 2.3.0 | 2 | `8b147a50441cf059…` | MIT License | clean (2026-12-27) |
| mcp-types | 2.3.0 | 2 | `968efdbdaedfab06…` | MIT License | clean (2026-12-27) |
| mdurl | 0.1.2 | 2 | `84008a41e51615a4…` | MIT License | clean (2026-12-27) |
| msgpack | 1.2.4 | 91 | `0221748c30ace75f…` | Apache-2.0 | clean (2026-12-27) |
| opentelemetry-api | 1.46.1 | 2 | `070965952c8c5c5f…` | Apache-2.0 | clean (2026-12-27) |
| packageurl-python | 0.17.6 | 2 | `1252ce3a102372ca…` | MIT License | clean (2026-12-27) |
| packaging | 26.4 | 2 | `81383611a09c1bc0…` | Apache-2.0 OR BSD-2-Clause | clean (2026-12-27) |
| pip | 26.3 | 2 | `6c36ae7da8695be6…` | MIT | clean (2026-12-27) |
| pip-api | 0.0.35 | 2 | `14dea05d7b3b68f4…` | Apache Software License | clean (2026-12-27) |
| pip-audit | 2.10.1 | 2 | `1eb4565d19ebe5d4…` | Apache Software License | clean (2026-12-27) |
| pip-requirements-parser | 32.0.1 | 2 | `4659bc2a667783e7…` | MIT | clean (2026-12-27) |
| platformdirs | 4.14.10 | 2 | `07e98f10d92bf06a…` | MIT | clean (2026-12-27) |
| pluggy | 1.7.0 | 2 | `7dd7b0d8832ba3cb…` | MIT License | clean (2026-12-27) |
| py-serializable | 2.2.0 | 2 | `2cce775abc5aac12…` | Apache Software License | clean (2026-12-27) |
| pycparser | 3.12 | 2 | `a076f3f489b39b43…` | BSD-3-Clause | clean (2026-12-27) |
| pydantic | 2.14.4 | 2 | `653a2ad9f6d88585…` | MIT | clean (2026-12-27) |
| pydantic-core | 2.50.5 | 140 | `004c784d4642bd11…` | MIT | clean (2026-12-27) |
| pygments | 2.21.0 | 2 | `2363c69b61c4a97c…` | BSD-2-Clause | clean (2026-12-27) |
| pyjwt | 2.15.1 | 2 | `42d59d631f7768a1…` | MIT | clean (2026-12-27) |
| pyparsing | 3.3.3 | 2 | `928ae7e20211f3b6…` | MIT | clean (2026-12-27) |
| pytest | 9.2.0 | 2 | `07acdcf88ec174f9…` | MIT | clean (2026-12-27) |
| pytest-asyncio | 1.5.0 | 2 | `557f255ee03cc84f…` | Apache-2.0 | clean (2026-12-27) |
| python-multipart | 0.0.37 | 2 | `d5b93904aa435d76…` | Apache-2.0 | clean (2026-12-27) |
| pyyaml | 6.0.5 | 75 | `00c1e74dbc5ce2b7…` | MIT License | clean (2026-12-27) |
| referencing | 0.37.0 | 2 | `381329a9f99628c9…` | MIT | clean (2026-12-27) |
| requests | 2.34.2 | 2 | `2a0d60c172f83ac6…` | Apache Software License | clean (2026-12-27) |
| rich | 15.0.0 | 2 | `33bd4ef74232fb73…` | MIT License | clean (2026-12-27) |
| rpds-py | 2026.9.1 | 128 | `00ba2d8c7dd4ee53…` | MIT | clean (2026-12-27) |
| ruff | 0.17.6 | 18 | `0692088e6b334555…` | MIT | clean (2026-12-27) |
| socksio | 1.0.0 | 2 | `95dc1f15f9b34e8d…` | MIT License | clean (2026-12-27) |
| sortedcontainers | 2.4.0 | 2 | `25caa5a06cc30b6b…` | Apache Software License | clean (2026-12-27) |
| sse-starlette | 3.7.1 | 2 | `9a8256e3e80a0fdc…` | BSD-3-Clause | clean (2026-12-27) |
| starlette | 1.11.2 | 2 | `1b1fea89bb142be4…` | BSD-3-Clause | clean (2026-12-27) |
| stevedore | 5.10.0 | 2 | `47c48dc09e759331…` | Apache-2.0 | clean (2026-12-27) |
| tomli | 2.5.0 | 65 | `069435bd5480429b…` | MIT | clean (2026-12-27) |
| tomli-w | 1.2.0 | 2 | `188306098d013b69…` | MIT License | clean (2026-12-27) |
| truststore | 0.10.5 | 2 | `30d36967ccaded5c…` | MIT | clean (2026-12-27) |
| typing-extensions | 4.16.0 | 2 | `481caa481374e813…` | PSF-2.0 | clean (2026-12-27) |
| typing-inspection | 0.4.5 | 2 | `7f16c411e7930dc7…` | MIT | clean (2026-12-27) |
| urllib3 | 2.8.0 | 2 | `0cf3cae568d36aa9…` | MIT | clean (2026-12-27) |
| uv | 0.13.13 | 19 | `126fb0b32079248b…` | MIT OR Apache-2.0 | clean (2026-12-27) |
| uvicorn | 0.56.0 | 2 | `060a22a20146effd…` | BSD-3-Clause | clean (2026-12-27) |

## External tools: `installer/tools.lock.json`

| Tool | Kind | Version | Status | Preinstalled | Pin | Licence | Advisory status |
|---|---|---|---|---|---|---|---|
| maigret | python | 0.6.7 | available | True | wheel sha256 `70ab6801f401b5de…` + lock | MIT | clean (2026-12-27) |
| opensquat | python | 2.3.1 | available | False | wheel sha256 `24254491d869919c…` + lock | GPL-3.0 | clean (2026-12-27) |
| carbon14 | python | 1.0.0 | available | False | wheel sha256 `e38d25d3aeb5a53e…` + lock | GPL-3.0 | clean (2026-12-27) |
| metadetective | python | 2.0.6 | available | False | wheel sha256 `aa7efb077d26df06…` + lock | AGPL-3.0 | clean (2026-12-27) |
| gitcolombo | python | 0.3.0 | available | False | wheel sha256 `2ba1b8e00941cf5d…` + lock | MIT | clean (2026-12-27) |
| alterx | binary | - | planned | False | none (planned) | MIT | n/a |

Shims that harden these tools: `installer/shims/{gitcolombo,metadetective,opensquat}.py`. See review finding L-9 on the gitcolombo shim.

## GUI (OSINT Studio) npm: `gui/package-lock.json`

The runtime dependencies are bundled into the committed `tools/osint_os/studio/static/`. On 2026-12-09 a rebuild from the lockfile (`vite build`) produced byte-identical output.

| Package | Version | Integrity (sha512, prefix) | Licence | Scope | Advisory status |
|---|---|---|---|---|---|
| @exodus/bytes | 1.16.0 | `IcpW84uEn3N7ETtN…` | MIT | dev/build | clean (2026-12-27) |
| @jridgewell/resolve-uri | 3.1.3 | `lhTtjtoEArWBjism…` | MIT | dev/build | clean (2026-12-27) |
| @jridgewell/sourcemap-codec | 1.6.0 | `T7jf+5zgsZHwNJ4l…` | MIT | dev/build | clean (2026-12-27) |
| @jridgewell/trace-mapping | 0.3.31 | `zzNR+SdQSDJzc8jo…` | MIT | dev/build | clean (2026-12-27) |
| @oxc-project/types | 0.161.0 | `9vJdwWhmlmA/bqyk…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-android-arm-eabi | 1.4.0 | `XvouOmCwiV6erLhn…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-android-arm64 | 1.4.0 | `Yp+iVZ3jPyljcLjH…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-darwin-arm64 | 1.4.0 | `vROGxLbehwpEJznz…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-darwin-x64 | 1.4.0 | `A12NhHpNYUBQn6zy…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-freebsd-x64 | 1.4.0 | `JQEGbCIyh3JiOZwW…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-linux-arm-gnueabihf | 1.4.0 | `uIqIOaVL+fXepn94…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-linux-arm64-gnu | 1.4.0 | `OLLIjbthXdV25tvt…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-linux-arm64-musl | 1.4.0 | `m82cq/8eVjEwNHiq…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-linux-ppc64-gnu | 1.4.0 | `PE0c4F0YSFEu8Ce0…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-linux-s390x-gnu | 1.4.0 | `dZdyz6Jopus+HPoG…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-linux-x64-gnu | 1.4.0 | `ORhO42q6+vHmpu9j…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-linux-x64-musl | 1.4.0 | `7vfFdVAExGFf2Kh9…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-openharmony-arm64 | 1.4.0 | `xR9cPk5OrPYlvVfb…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-wasm32-wasi | 1.4.0 | `Bi7qc/VJz4duyeXT…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-win32-arm64-msvc | 1.4.0 | `/MMbq8Mi+juPmbS2…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/binding-win32-x64-msvc | 1.4.0 | `5o9rlhYacTJjg6lm…` | MIT | dev/build | clean (2026-12-27) |
| @rolldown/pluginutils | 1.1.2 | `9r1cDtD0TxNBF9lV…` | MIT | dev/build | clean (2026-12-27) |
| @types/chai | 5.2.3 | `Mw558oeA9fFbv65/…` | MIT | dev/build | clean (2026-12-27) |
| @types/deep-eql | 4.0.2 | `c9h9dVVMigMPc4bw…` | MIT | dev/build | clean (2026-12-27) |
| @types/estree | 1.0.11 | `YBdNe5JcjYR0sPhJ…` | MIT | dev/build | clean (2026-12-27) |
| @vitest/mocker | 5.1.2 | `UGc97wUIy0Ji2+9G…` | MIT | dev/build | clean (2026-12-27) |
| @vitest/spy | 5.1.2 | `PQl0/3+p9GaY71+M…` | MIT | dev/build | clean (2026-12-27) |
| assertion-error | 2.0.1 | `Izi8RQcffqCeNVgF…` | MIT | dev/build | clean (2026-12-27) |
| bcp-47 | 2.1.2 | `wsv86UuNFuPnVieK…` | MIT | dev/build | clean (2026-12-27) |
| bcp-47-match | 2.0.3 | `JtTezzbAibu8G0R9…` | MIT | dev/build | clean (2026-12-27) |
| chai | 6.3.0 | `XWAtwJ6OHO+tj0EK…` | MIT | dev/build | clean (2026-12-27) |
| cytoscape | 3.35.0 | `sMvBIXiGMnhkCaWz…` | MIT | **runtime** | clean (2026-12-27) |
| data-urls | 8.0.0 | `JQUCCK+/CAGbGGx6…` | MIT | dev/build | clean (2026-12-27) |
| decimal.js | 10.6.0 | `YpgQiITW3JXGntzd…` | MIT | dev/build | clean (2026-12-27) |
| detect-libc | 2.1.2 | `Btj2BOOO83o3WyH5…` | Apache-2.0 | dev/build | clean (2026-12-27) |
| entities | 9.0.0 | `oJFNDJg3kTPwAD1c…` | BSD-2-Clause | dev/build | clean (2026-12-27) |
| es-module-lexer | 2.3.2 | `poHGpORABojJJucn…` | MIT | dev/build | clean (2026-12-27) |
| estree-walker | 3.0.3 | `7RUKfXgSMMkzt6Zu…` | MIT | dev/build | clean (2026-12-27) |
| expect-type | 1.4.0 | `KfYbmpRm0VbLjEvV…` | Apache-2.0 | dev/build | clean (2026-12-27) |
| fdir | 6.5.0 | `tIbYtZbucOs0BRGq…` | MIT | dev/build | clean (2026-12-27) |
| fsevents | 2.3.3 | `5xoDfX+fL7faATna…` | MIT | dev/build | clean (2026-12-27) |
| html-encoding-sniffer | 7.0.0 | `UikN5yr7xsCDAq87…` | MIT | dev/build | clean (2026-12-27) |
| is-alphabetical | 2.0.1 | `FWyyY60MeTNyeSRp…` | MIT | dev/build | clean (2026-12-27) |
| is-alphanumerical | 2.0.1 | `hmbYhX/9MUMF5uh7…` | MIT | dev/build | clean (2026-12-27) |
| is-decimal | 2.0.1 | `AAB9hiomQs5DXWcR…` | MIT | dev/build | clean (2026-12-27) |
| is-potential-custom-element-name | 1.0.1 | `bCYeRA2rVibKZd+s…` | MIT | dev/build | clean (2026-12-27) |
| jsdom | 31.0.1 | `CbhJL8ZQg3eKswxS…` | MIT | dev/build | clean (2026-12-27) |
| lightningcss | 1.33.0 | `WkUDrojuJs0xkgGf…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lightningcss-android-arm64 | 1.33.0 | `gEpRTalKdosp4Bb8…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lightningcss-darwin-arm64 | 1.33.0 | `Sciaz8eenNTKn9b3…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lightningcss-darwin-x64 | 1.33.0 | `Z5UPAxzrjlWNNyGy…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lightningcss-freebsd-x64 | 1.33.0 | `QQM/Ti/hQajJwCY+…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lightningcss-linux-arm-gnueabihf | 1.33.0 | `N7FVBe6iS24MlM6R…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lightningcss-linux-arm64-gnu | 1.33.0 | `j2v/itmy4HlNxlc6…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lightningcss-linux-arm64-musl | 1.33.0 | `yiO5ROMuYQgXbC60…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lightningcss-linux-x64-gnu | 1.33.0 | `ar+Ju7LmcN0Jo4Fp…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lightningcss-linux-x64-musl | 1.33.0 | `RYiYbkokw0trfKqq…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lightningcss-win32-arm64-msvc | 1.33.0 | `1K+MPfLSFVpphzpd…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lightningcss-win32-x64-msvc | 1.33.0 | `OlEICDx/Xl0FqSp4…` | MPL-2.0 | dev/build | clean (2026-12-27) |
| lru-cache | 11.5.4 | `B8nJCTi8JuSaDBg0…` | BlueOak-1.0.0 | dev/build | clean (2026-12-27) |
| magic-string | 1.4.5 | `oLLC2+YvQUfAa+vx…` | MIT | dev/build | clean (2026-12-27) |
| nanoid | 3.3.20 | `uKdg2G3GNCKQn9by…` | MIT | dev/build | clean (2026-12-27) |
| napi-windows-process-start-time | 0.1.0 | `zHxhzKsIFu3elch3…` | MIT | dev/build | clean (2026-12-27) |
| obug | 3.0.0 | `5vvB5+W7ePv+p3uq…` | MIT | dev/build | clean (2026-12-27) |
| parse5 | 8.1.1 | `EcR/6WDcU7b2N3vQ…` | MIT | dev/build | clean (2026-12-27) |
| parse5-parser-stream | 8.1.1 | `hMcVbbUJcQmP8rUR…` | MIT | dev/build | clean (2026-12-27) |
| picocolors | 1.1.1 | `xceH2snhtb5M9liq…` | ISC | dev/build | clean (2026-12-27) |
| picomatch | 4.0.7 | `qcJu88Q2IWqJsDD5…` | MIT | dev/build | CVE-2026-112366, -138148, no fix yet: build only, see 1.0.0 |
| postcss | 8.5.34 | `P1Qzj0XXZjMda74C…` | MIT | dev/build | clean (2026-12-27) |
| punycode | 2.3.1 | `vYt7UD1U9Wg6138s…` | MIT | dev/build | clean (2026-12-27) |
| react | 19.3.1 | `QNhWdt7nrgVWWQG5…` | MIT | **runtime** | clean (2026-12-27) |
| react-dom | 19.3.1 | `Y0bARz53lhEC1NMC…` | MIT | **runtime** | clean (2026-12-27) |
| rolldown | 1.4.0 | `Ta8smLdthVphb6Zm…` | MIT | dev/build | clean (2026-12-27) |
| saxes | 6.0.0 | `xAg7SOnEhrm5zI3p…` | ISC | dev/build | clean (2026-12-27) |
| scheduler | 0.28.0 | `juorfCmIkIw8tT+p…` | MIT | **runtime** | clean (2026-12-27) |
| source-map-js | 1.3.0 | `pdUVfIWcK0kCgK83…` | BSD-3-Clause | dev/build | clean (2026-12-27) |
| std-env | 4.3.0 | `OtU/EgQ1kIm5KwqQ…` | MIT | dev/build | clean (2026-12-27) |
| tinybench | 6.2.5 | `b/8GRMdnY4cqkfCL…` | MIT | dev/build | clean (2026-12-27) |
| tinyexec | 1.5.1 | `ncVVchJeBcLMSNzA…` | MIT | dev/build | clean (2026-12-27) |
| tinyglobby | 0.2.17 | `wXR/dYpcqKmfWpEd…` | MIT | dev/build | clean (2026-12-27) |
| tldts | 7.6.6 | `adv1gIMp9hXM1LDU…` | MIT | dev/build | clean (2026-12-27) |
| tldts-core | 7.6.6 | `WcgEuYSUY9eVtmGx…` | MIT | dev/build | clean (2026-12-27) |
| tough-cookie | 6.1.0 | `FTxc8u8Kl2tz0Lat…` | BSD-3-Clause | dev/build | clean (2026-12-27) |
| tr46 | 7.0.0 | `BcDSDW+SIGWVOns1…` | MIT | dev/build | clean (2026-12-27) |
| undici | 8.14.1 | `mZ8eZekRw1Cv94xA…` | MIT | dev/build | clean (2026-12-27) |
| vite | 8.4.2 | `d4dCHvfwICKgIMhj…` | MIT | dev/build | clean (2026-12-27) |
| vitest | 5.1.2 | `VIa2wXV208WraXUb…` | MIT | dev/build | clean (2026-12-27) |
| w3c-xmlserializer | 6.0.0 | `4Nsy8K5Tr6SPDH9j…` | MIT | dev/build | clean (2026-12-27) |
| webidl-conversions | 8.0.1 | `BMhLD/Sw+GbJC21C…` | BSD-2-Clause | dev/build | clean (2026-12-27) |
| whatwg-mimetype | 5.0.0 | `sXcNcHOC51uPGF0P…` | MIT | dev/build | clean (2026-12-27) |
| whatwg-url | 17.3.1 | `PjZzw+QY5MEyuQkR…` | MIT | dev/build | clean (2026-12-27) |
| why-is-node-running | 3.2.1 | `Tb2FUhB4vUsGQlfS…` | MIT | dev/build | clean (2026-12-27) |
| xml-name-validator | 5.0.0 | `EvGK8EJ3DhaHfbRl…` | Apache-2.0 | dev/build | clean (2026-12-27) |
| xmlchars | 2.2.0 | `JZnDKK8B0RCDw84F…` | MIT | dev/build | clean (2026-12-27) |

## AI CLIs: `installer/locks/ai-clis/*/package-lock.json`

Installed on demand by `/usr/lib/osint-os/ai/install-cli`, using `npm ci --ignore-scripts` against the public registry. They run as `osint-ai`.

| Package | Version | Integrity (sha512, prefix) | Licence | Platform | Advisory status |
|---|---|---|---|---|---|
| @anthropic-ai/claude-code | 2.1.337 | `JuH7xI6IzMtpOGbl…` | SEE LICENSE IN README.md | any/any | clean (2026-12-27) |
| @anthropic-ai/claude-code-darwin-arm64 | 2.1.337 | `7cFftiaL0zheWdlM…` | SEE LICENSE IN LICENSE.md | darwin/arm64 | clean (2026-12-27) |
| @anthropic-ai/claude-code-darwin-x64 | 2.1.337 | `J3yNExF9wP3Ob78H…` | SEE LICENSE IN LICENSE.md | darwin/x64 | clean (2026-12-27) |
| @anthropic-ai/claude-code-linux-arm64 | 2.1.337 | `qsDicYqT3y0KDVh2…` | SEE LICENSE IN LICENSE.md | linux/arm64 | clean (2026-12-27) |
| @anthropic-ai/claude-code-linux-arm64-musl | 2.1.337 | `o+DE9MeaUxNdWUtb…` | SEE LICENSE IN LICENSE.md | linux/arm64 | clean (2026-12-27) |
| @anthropic-ai/claude-code-linux-x64 | 2.1.337 | `Wce/AADPVSsX4txV…` | SEE LICENSE IN LICENSE.md | linux/x64 | clean (2026-12-27) |
| @anthropic-ai/claude-code-linux-x64-musl | 2.1.337 | `5eD3uvDWaLQHKFiF…` | SEE LICENSE IN LICENSE.md | linux/x64 | clean (2026-12-27) |
| @anthropic-ai/claude-code-win32-arm64 | 2.1.337 | `oTUESPT8saSqeMsG…` | SEE LICENSE IN LICENSE.md | win32/arm64 | clean (2026-12-27) |
| @anthropic-ai/claude-code-win32-x64 | 2.1.337 | `UL6I9L06tdtIB0hU…` | SEE LICENSE IN LICENSE.md | win32/x64 | clean (2026-12-27) |
| @openai/codex | 0.175.0 | `sKjmKQxqx9+m5pQG…` | Apache-2.0 | any/any | clean (2026-12-27) |
| @openai/codex-darwin-arm64 | 0.175.0-darwin-arm64 | `+v4q0Nr+JAyyqrJG…` | Apache-2.0 | darwin/arm64 | clean (2026-12-27) |
| @openai/codex-darwin-x64 | 0.175.0-darwin-x64 | `u/qlP419Xjey2dNC…` | Apache-2.0 | darwin/x64 | clean (2026-12-27) |
| @openai/codex-linux-arm64 | 0.175.0-linux-arm64 | `R92W06UmBMX8NaLn…` | Apache-2.0 | linux/arm64 | clean (2026-12-27) |
| @openai/codex-linux-x64 | 0.175.0-linux-x64 | `Kl0Q6Kb+1/bNJn9p…` | Apache-2.0 | linux/x64 | clean (2026-12-27) |
| @openai/codex-win32-arm64 | 0.175.0-win32-arm64 | `W7DPRnh7X9w35jKT…` | Apache-2.0 | win32/arm64 | clean (2026-12-27) |
| @openai/codex-win32-x64 | 0.175.0-win32-x64 | `m5YCGmkfS6hGCmeu…` | Apache-2.0 | win32/x64 | clean (2026-12-27) |

## Kali-packaged tools and security-relevant packages: `os/kali-config/variant-osint/package-lists/osint.list.chroot`

Version is from the package list of the 0.9.0 image. The hash source is APT (signed `InRelease` → `Packages` → `.deb` sha256). *Fixable* is the number of CVEs that Debian `sid` has fixed in a newer version than ours (see [os-package-cves.md](os-package-cves.md)).

| Package | Version (image) | Licence | Fixable CVEs (sid) | Status |
|---|---|---|---|---|
| nftables | 1.1.7-3 | GPL-2.0 | 0 | clean (tracker) |
| apparmor | 5.0.2-8 | GPL-2.0 | 0 | clean (tracker) |
| apparmor-utils | 5.0.2-8 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| apparmor-profiles | 5.0.2-8 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| bubblewrap | 0.13.1-1 | LGPL-2.0+ | 0 | clean (tracker) |
| libpam-pwquality | 1.4.5-5+b3 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| debsecan | 0.4.20.2 | GPL-2.0 | 0 | clean (tracker) |
| libsecret-tools | 0.21.8.2-2 | LGPL-2.1 | 0 | clean (tracker) |
| gnome-keyring | 51.1-3 | GPL-2.0/LGPL-2.0 | 0 | clean (tracker) |
| mat2 | 0.15.0-1.1 | LGPL-3.0 | 0 | clean (tracker) |
| keepassxc | 2.8.0+dfsg1-1 | GPL-2.0/3.0 | 0 | clean (tracker) |
| tor | 0.4.9.18-1 | BSD-3-Clause | 0 | clean (tracker) |
| torsocks | 2.5.0-6 | GPL-2.0 | 0 | clean (tracker) |
| python3 | 3.14.8-1 | PSF-2.0 | 0 | clean (tracker) |
| python3-venv | 3.14.8-1 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| python3-gi | 3.58.1-1+b1 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| gir1.2-gtk-3.0 | 3.24.52-3 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| gir1.2-webkit2-4.1 | 2.54.5-1 | LGPL-2.1/BSD | 0 | clean (tracker) |
| zenity | 4.2.2-1 | LGPL-2.1 | 0 | clean (tracker) |
| firefox-esr | 153.8.0esr-2 | MPL-2.0 | 103 | **103 fixable**, see os-package-cves |
| theharvester | 4.11.1-0kali2 | GPL-2.0 | 0 | clean (tracker) |
| dnsrecon | 1.6.3-1 | GPL-2.0 | 0 | clean (tracker) |
| libimage-exiftool-perl | 13.55+dfsg-1 | Artistic/GPL | 1 | **1 fixable**: CVE-2026-151084 (EPSS 0.113), needs copying of tags or the option Struct; our one call has neither (`test_exiftool_only_reads`). Since 1.6.0 hostile sites choose files for it; confined, see exceptions.md |
| poppler-utils | 26.11.0-3 | GPL-2.0 | 15 open, 0 fixable | see "Text extraction (0.3.0)" |
| tesseract-ocr | 5.5.4-1 | Apache-2.0 | 0 | clean (tracker; all 16 entries resolved) |
| tesseract-ocr-eng, -kor (+ -osd); -cym until 0.7.0; more languages: see 0.8.0 | 1:4.1.0-2 | Apache-2.0 | 0 | data only, clean (tracker) |
| ffmpeg | 7:9.1-3 | LGPL/GPL | 0 (65 open) | used by media.ocr with a fixed demuxer and decoder |
| yt-dlp | 2026.12.12-1 | Unlicense | 0 | clean (tracker) |
| gallery-dl | 1.32.22-1 | GPL-2.0 | 0 | clean (tracker) |
| gitxray | 1.0.20-0kali1 | AGPL-3.0 | 0 | clean (tracker) |
| python3-shodan | 1.31.0-3 | MIT | 0 | clean (tracker) |
| whois | 5.6.6 | GPL-2.0 | 0 | clean (tracker) |
| bind9-dnsutils | 1:9.20.31-1 | MPL-2.0 | 0 | clean (tracker) |
| waymore | 6.1-1 | MIT | 0 | clean (tracker) |
| fonts-inter-variable | 4.1+ds1-4 | see /usr/share/doc/*/copyright | 0 | metapackage/fonts |
| fonts-noto-cjk | 1:20240730+repack1-1 | see /usr/share/doc/*/copyright | 0 | metapackage/fonts |
| fonts-noto-core | 20201225-6 | see /usr/share/doc/*/copyright | 0 | metapackage/fonts |
| libwebkit2gtk-4.1-0 | 2.54.5-1 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| linux-image-amd64 | 7.3.7-1kali4 | see /usr/share/doc/*/copyright | 1174 | **1174 fixable**, see os-package-cves |
| sudo | 1.9.17p2-12 | see /usr/share/doc/*/copyright | 5 | **5 fixable**: sudo_logsrvd, SSSD rules, intercept mode; one without a text. Our sudoers were not checked for these |
| openssl | 3.6.5-2 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |
| pipewire | 1.6.12-1+b1 | see /usr/share/doc/*/copyright | 0 | clean (tracker) |

Notes:
- Not in the image any more, so without a row: `kali-linux-core`, `kali-desktop-live`, `kali-desktop-xfce`, `lynis`, `sqlite3`, `jq`, `subfinder`, `dnsx`, `gitleaks`, `sn0int`, `sherlock`, `amass`. `removed-packages.txt` in `/usr/lib/osint-os` is the list that the build checks.
- `nodejs`/`npm` are not in the image, so `install-cli` cannot work offline. If a user runs `apt install npm`, the npm version they get is not pinned (review finding I-4).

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
constant name, and has a time and output limit. ffmpeg is told the demuxer and decoder, which our own look
at the first bytes chooses, so a crafted file cannot select another parser.

**Exposure since 1.6.0 (2026-12-29).** Until then a person chose every file. Now, in a case with "AI may open web
pages", `open_page` takes pictures and documents from pages, so a hostile site chooses the file:

| Program | Files from the web that reach it |
|---|---|
| exiftool | all that are taken: JPEG, PNG, WebP, GIF, BMP, TIFF, HEIC, AVIF; PDF, RTF, Word, Excel, PowerPoint, OpenDocument, HWP |
| ffmpeg | JPEG, PNG, WebP, GIF, BMP, TIFF (one fixed demuxer and decoder for each) |
| tesseract with leptonica | the same six; large and small JPEG and PNG only after ffmpeg has drawn them again |
| pdftotext | PDF |

HEIC, AVIF and SVG are never decoded. At most 10 MB a file as shipped, one file in a call. The sandbox stays as
above: no network, no home, limits of time and memory. "Possibly reachable" above therefore counts more than before,
so a fixed version of these four packages is to be taken as soon as Kali has it.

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

## GitHub Actions and build container (checked 2026-12-27)

Pinned by commit in `.github/workflows/`. Each commit is the one that the upstream version tag names. No action has write access to the repository except in
the jobs that make a release or open an issue.

| Action | Version | Commit |
|---|---|---|
| `actions/attest-build-provenance` | 4.2.2 | `4d101475d8b20a2381f78447822ac1eab6504dd8` |
| `actions/checkout` | 7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `actions/download-artifact` | 8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| `actions/setup-node` | 7.1.0 | `949feb2413d6458794dcd2491c4babbbce0c15c1` |
| `actions/setup-python` | 7.1.0 | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` |
| `actions/upload-artifact` | 7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| `docker.io/kalilinux/kali-rolling` | push of 2026-12-06 | `sha256:007d88a0c53beea522372fcb259cf07e2134e1fbeb10ac5dcfdaf2b56a3ee8cd` (index digest) |

OSV has no advisory for any of these versions. setup-node 7.2.0 is out.

## 1.0.0: five pins with fixes (checked 2026-12-27)

No package was added. None of these CVEs is in CISA KEV. The new versions have no advisory in OSV, by name and by repository.

| Package | From | To | Fixes (highest EPSS) | Reachable in 0.9.0 |
|---|---|---|---|---|
| starlette | 1.10.0 | 1.11.2 | CVE-2026-155725, -155940, -156195, -152758 (0.011) | no: no form, no route with two parameters in one segment; -152758 is for Windows |
| python-multipart | 0.0.34 | 0.0.37 | CVE-2026-149228, -154331, -154999 (0.007) | no: no form or upload; -154999 is for Windows |
| httpx2, httpcore2 | 2.18.1 | 2.18.2 | CVE-2026-147464, -157059 (0.005) | not found: only a dependency of mcp |
| pyyaml (CI only) | 6.0.4 | 6.0.5 | CVE-2026-142207 | no: this pin is not in the image |

Without a fixed release:

| Package | CVE | Why it does not block |
|---|---|---|
| httpx 0.29.0 | CVE-2026-142228, -142229 (memory use while decoding an answer) | no fixed release. `core/net.py` decodes itself with a limit; answers of AI providers are the open path, contract S5 of 1.0.0 |
| setuptools 84.2.1 | CVE-2026-145817 (exclude patterns) | build host only; we use no exclude patterns |
| picomatch 4.0.7 | CVE-2026-112366, -138148 | build and test of the GUI only, works on our own file names |

The AI CLIs stay at claude-code 2.1.337 and codex 0.175.0 (2.1.358 and 0.180.0 are out, no advisory for either version): an update bundle cannot carry them,
and nobody has tried our sandbox with the new ones.

Licence texts that a wheel does not bring stand in `installer/licences/`: xmind 1.2.0 (MIT, from its repository) and c2pa-python 0.39.2 (MIT or Apache-2.0,
from its source archive).

## 1.0.1 (checked 2026-12-28)

No dependency was added and no Python or npm pin changed. The audit asked again: `pip-audit` (PyPI and OSV) for ten Python locks and OSV for 94 npm
packages show nothing new; httpx (table above) still has no fixed release.

Kali packages that a new build brings, found missing in the image of 1.0.0:

| Package | From | To | Fixes | Reachable in 1.0.0 |
|---|---|---|---|---|
| libgme0 | 0.6.5-1 | 0.6.6-1 | CVE-2026-151647, -151648 (High) | yes: a file that calls itself a video reaches it through `ffmpeg -i`, in the sandbox without network; it stops ffmpeg |
| libnet-ssleay-perl | 1.96-2 | 2.00-1 | CVE-2026-92292 (Critical) | no caller found that takes a proxy and a host name from outside |

Without a fixed release: accountsservice 26.27.3-2, CVE-2026-155683 (line breaks in password data change any account). Changing the data of an account
needs the administrator's password here. Watched by `osint security`.

From Debian, before Kali has it (`os/ahead-of-kali.lock`, approved by the owner on 2026-12-28 for 1.0.1 and on 2026-12-30 for 2.0.0):

| Package | From | To | SHA-256 of the `.deb` | Fixes |
|---|---|---|---|---|
| firefox-esr | 153.8.0esr-2 (Kali) | 153.9.0esr-1 (Debian sid) | amd64 `2060433f22f95799…`, arm64 `66ca4b33bd89c688…` | 103 CVEs, 15 described as sandbox escapes |

Kali hands on Debian's file unchanged: the amd64 `.deb` of 153.8.0esr-2 has the same SHA-256 in both archives. `os/build.sh` takes the file from
Debian's archive of all versions over https and checks the hash; hook 0400 installs it with `dpkg` and fetches nothing else. No source of packages is added:
later versions come from Kali as before. The line leaves the lock as soon as Kali has this version, and the build says so. An update from 1.0.0 does not
bring this Firefox; `osint security` shows it there when Kali has it.

## 1.1.0: packages (checked 2026-12-29)

Four new entries in the package list. `spice-vdagent` and `gir1.2-vte-2.91`: at the owner's request. `fcitx5-frontend-qt6`: without it no Hangul can be
typed in the terminal (QTerminal, Qt 6). `libgtk-3-bin` was in the image already, as a dependency; the page renderer needs its `broadwayd`, so it is named now.
All come from Kali, signed: versions and hashes are from its index of 2026-12-29, whose SHA-256 is the one in `InRelease`. No Critical or High with a fix
is open for any of them, and none of their CVEs is in CISA KEV (catalogue 2026.12.28).

| Package | Version | SHA-256 of the amd64 `.deb` | Why |
|---|---|---|---|
| spice-vdagent | 0.23.0-4 | `3fb6070ceb5516a231de7024bca444e0f424b0a2f0a27219f86d6b1e01f99718` | clipboard with the host, off as shipped (HARDENING #30). Needs nothing that was not there |
| gir1.2-vte-2.91 | 0.84.1-1+b1 | `e0e8978c540a8aa2b2644fefcddf01b4ef73122cf39cb675d7cad345b7edfea6` | terminal in Studio |
| libvte-2.91-0 | 0.84.1-1+b1 | `88c13557d0045e157e6e7e8e4b9dee96f2a6a924f529fa27bae4b483e59464db` | needed by it |
| libvte-2.91-common | 0.84.1-1+b1 | `dd4c8284fc8f51c10e2d289fce935688d3e2548abe97ad19c80c9f21d90e617d` | needed by it |
| libsimdutf35 | 9.3.0+really9.1.2-1 | `bdd29648959ed9e9e231c2f0d52a27f5118a6966149d5d40f02c06ac6891d8ed` | needed by libvte: checks and converts UTF-8 |
| fcitx5-frontend-qt6 | 5.1.17-1 | `34e374c9aa7d4e094cbca1184cc0605f2d8c19a2f1239a2627280aae00d021bc` | Hangul in Qt 6 programs: terminal, KeePassXC |
| libfcitx5-qt6-1 | 5.1.17-1 | `ef37f04964a409adbc5b8f7dbfee2cb26c8c6d871caa6d425443b3a8f5925f6e` | needed by it |
| libfcitx5-qt-data | 5.1.17-1 | `7ac900169342d5c74003d85d13da144f06874baebc22329a895ebe394c864204` (all architectures) | needed by it |
| libqt6waylandclient6 | 6.11.2+dfsg-5 | `d8a6af4e5f374c5c2b641bf5b643d787cf040406a66960a66ccd0be18bda3c52` | needed by it; in the image since before 1.0.1 |
| libgtk-3-bin | 3.24.52-3 | `662fd05cac29935b0df66ab78815763d90d6941abeec53e814a9318c517f28a6` | `broadwayd` for pages with JavaScript; in the image before |

Kali is a rolling archive: the hash is of the file that was read, a later build takes the version of its day.

| Package | CVE | Fixed in |
|---|---|---|
| spice-vdagent | CVE-2026-57965 (integer and heap overflow, data from the host), CVE-2026-57966 (path of a transferred file) and CVE-2026-57964 (Debian gives no text) | 0.23.0-3 |
| spice-vdagent | CVE-2020-25650, -25651, -25652, -25653 | 0.20.0-2 |
| spice-vdagent | CVE-2017-15108 | 0.18.0-1 |
| vte2.91 | CVE-2024-37535 (OSV lists it for our version too; Debian's tracker, which OSV takes it from, says fixed) | 0.76.3-6 |
| gtk+3.0 | CVE-2024-6655 | 3.24.43-1 |
| gtk+3.0 | CVE-2013-7447, CVE-2014-1949 | 3.11.8-1 |
| fcitx5-qt, simdutf | none known, neither in the tracker nor in OSV | - |

Still to come from Kali: `qt6-base` 6.11.2+dfsg-10. All Qt 6 programs of the image have used 6.11.2+dfsg-5 since before 1.0.1; `libqt6waylandclient6` is one
library of the same source and is only used under Wayland (the desktop is X11). Debian has fixed eight CVEs since, none of them High. Kali's pool has the
packages on 2026-12-29, its index does not name them yet: a build takes them as soon as it does.

| CVE | CVSS 4.0 base | EPSS | Fixed in | What |
|---|---|---|---|---|
| CVE-2026-105923 | 6.7 Medium | 0.002 | -8 | an SVG picture stops a QML program |
| CVE-2026-105924 | 6.8 Medium | not asked | -8 | CBOR to JSON, crash |
| CVE-2026-15037 | 6.3 Medium | not asked | -6 | text written into XML without escaping |
| CVE-2026-95620, -96432 | 5.9 Medium | 0.003 | -8 | an HTTP/2 server stops the program |
| CVE-2026-131915 | 5.8 Medium | 0.003 | -10 | XML reader keeps old state |
| CVE-2026-82292 | 5.7 Medium | 0.002 | -9 | XML document, crash |
| CVE-2026-116337 | 2.3 Low | 0.004 | -9 | HTTP answer uses much memory |

`osint security` watches all of them. Known fault without a security effect: the agent crashes when its daemon ends.

## 1.3.0: packages (checked 2026-12-29)

One new entry in the package list. The page renderer (`core/webkit_page.py`) gets WebKit's picture of a page as a cairo surface, and Python cannot read that
without this package. It was in the image already, as a dependency of `mat2`; it is named so that it does not leave with it. Version and hash are from Kali's
index of 2026-12-29 07:01 UTC, whose SHA-256 is the one in `InRelease`. No CVE is known for either source package, neither in OSV nor in Debian's tracker, and
none is in CISA KEV (catalogue 2026.12.28).

| Package | Version | SHA-256 of the amd64 `.deb` | Why |
|---|---|---|---|
| python3-gi-cairo (source `pygobject` 3.58.1-1) | 3.58.1-1+b1 | `efa350c42bdca3dc84371050c8a3f8160fae42f831597d8fcbb89a6cbba341ad` | the picture of a page |
| python3-cairo (source `pycairo`) | 1.29.2-1 | `627d80652fbf7ff38704bff66e4ba1dfa0f26b418b78b9b5bdb5db6213846766` | needed by it; in the image before |

## 1.7.0: list of towns (data only, checked 2026-12-29)

`tools/osint_os/data/places.bin`: 144,665 towns to name the nearest one of a position without a network (`core/places.py`). 1,284,503 bytes, sha256
`45f75b5d10ed3970e7bdb23e4fc475efe58ff3324e1645ad41dc64f74f8bafd8`. `tools/scripts/make_places.py` checks the hashes below and writes it from two packages of PyPI, which
it reads as archives: nothing in them is installed, run or shipped. No package was added to any lock.

| Input | Pin (as PyPI's JSON gives it) | Taken out of it | Advisories |
|---|---|---|---|
| reverse_geocoder 1.5.1, sdist (2016-09-15, LGPL) | `2a2e781b5f69376d922b78fe8978f1350c84fce0ddb07e02c834ecf98b57c75c` | `rg_cities1000.csv`, of 2015-04-11, sha256 `1de56dc32b0308c6094d5d833441c8ca25827f24e9a6a4cc144223ab5f9b65bf`: the world without South Korea | none on PyPI |
| geonamescache 3.0.2, wheel (2026-07-28, MIT) | `b830e8942f2d58c7e68782dcf4dff2ffe8c4104a35ee881ed1ad4023cefcdba4` | the 306 places of South Korea in `data/cities1000.json`, with Korean names | none on PyPI |

- Both are data of [GeoNames](https://www.geonames.org/), CC BY 4.0. The host of GeoNames could not be reached from the build machine; the licence was read in the
  copy of its readme in [Android](https://android.googlesource.com/platform/external/geonames/). Attribution: `third-party-data.txt`, Studio > About, item card, report.
- Two packages, because the first is from 2015, has half as many Korean places, and gives some of them Japanese readings (`Neietsu` for 영월).
- Changed by us: see the head of the script. 50 Korean names are set by hand there (`KO`) and can be reviewed line by line.
- The reader compares the SHA-256 with the one in `core/places.py` once, and checks the size of the file, of the head and of every block while unpacking; a damaged file means no town, not an error.
