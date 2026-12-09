# Image package CVE cross-check: OSINT OS 0.1.0 test build (`out-b2`)

Checked **2026-12-09** by role ⑩. Inputs:
- Package manifest `/srv/builder/build/out-b2/osint-os-0.1.0-amd64.packages`: 1781 binary packages (name, version), mapped to 1115 source packages. The binary-to-source mapping comes from the Kali rolling `main/binary-amd64/Packages.gz` fetched on 2026-12-09. Unmapped binaries (`amd64-microcode, intel-microcode, torbrowser-launcher`) were treated as their own source.
- Debian Security Tracker JSON (`https://security-tracker.debian.org/tracker/data/json`, fetched 2026-12-09), release **`sid`**.
- CISA KEV catalogue 2026.12.08 (1 815 entries). EPSS from api.first.org (2026-12-08).
- Script: Debian-policy version comparison, and our source version is compared with the tracker's `fixed_version` for `sid`. Scripts were kept under `/tmp/sec-scripts/` and are not in the repo.

> **Approximation.** Kali rolling tracks Debian testing/unstable but adds Kali-only packages and its own kernel (`7.2.15-1kali1`). The Debian tracker does not cover those, and it has no entries for Kali-specific version suffixes. A *fixable* row means that Debian sid ships a fix newer than our version. It does **not** prove that Kali has the fix yet: for all but one CVE, the current kali-rolling archive (2026-12-09) has the same version as our image. For `sid`, the tracker almost never sets `urgency` on resolved entries, so the severity column below uses Debian urgency where it is set. Use the release gate's grype/debsecan output for CVSS-based severities.

## Counts

| Bucket | CVE entries | Source packages |
|---|---|---|
| Fixed in sid in a version newer than ours (*fixable*) | 3393 | 25 |
|  of which already fixed in current kali-rolling (a rebuild picks it up) | 1 | 1 (`jpeg-xl` CVE-2026-82522) |
| Open in sid, no fix yet | 807 | 151 |

Debian urgency of *open* entries: unimportant: 486, not yet assigned: 316, low: 5. All 3393 *fixable* entries have urgency `not yet assigned` in sid.

### Fixable, by source package

| Source package | Our version | sid fixed version(s) | CVEs | Relevance to OSINT OS |
|---|---|---|---|---|
| linux | 7.2.15-1kali1 | 7.3.6-1, 7.3.4-1, 7.3.7-1 | 2826 | kernel; Kali ships its own kernel and lags sid (7.2 → 7.3). Most entries are kernel-CNA bulk assignments. |
| webkit2gtk | 2.52.6-1 | 2.54.0-1, 2.54.3-1 | 261 | **Studio shell renderer**. It renders only our own CSP-locked localhost pages, so hostile web content never reaches it. KEV hit, see below. |
| firefox-esr | 153.8.0esr-2 | 153.9.0esr-1 | 103 | **The investigator's browser for hostile sites**: highest exposure |
| ffmpeg | 7:9.0.2-6 | 7:9.1-3 | 89 | media parsing (yt-dlp/gallery-dl post-processing, thumbnails) |
| imagemagick | 8:7.1.2.35+dfsg1-2 | 8:7.1.2.36+dfsg1-1 | 27 | image parsing (desktop thumbnails, tools) |
| python-filelock | 4.2.8-1 | 4.3.1-1 | 27 | python3-filelock (Kali packaged tools) |
| qtbase-opensource-src | 5.15.19+dfsg-5 | 5.15.19+dfsg-10, 5.15.19+dfsg-9, 5.15.19+dfsg-7 | 13 | Qt5 (keepassxc, qterminal) |
| qt6-base | 6.11.2+dfsg-5 | 6.11.2+dfsg-8, 6.11.2+dfsg-9, 6.11.2+dfsg-6 | 7 | Qt6 apps |
| jxrlib | 1.2~git20261102.1ef17dd-1 | 1.4.7-1 | 6 | image codec |
| python3.14 | 3.14.10-1 | 3.14.11-1 | 6 | system python (Studio shell, app venv interpreter) |
| python3.15 | 3.15.2-1 | 3.15.3-1 | 6 | python3.15 (pulled in by Kali) |
| glib2.0 | 2.90.1-2 | 2.90.2-1 | 4 | core desktop library |
| djvulibre | 3.5.30.1-2 | 3.5.30.1-3 | 3 | document parser |
| dbus | 1.16.4-1 | 1.16.6-1 | 2 | IPC daemon |
| alsa-lib | 1.2.16.1-2 | 1.2.16.1-3 | 2 | audio |
| glibc | 2.43-8 | 2.43-9 | 2 | C library |
| bzip2 | 1.0.8-6 | 1.0.8-7 | 1 | compression |
| cups | 2.4.20-3 | 2.4.21-1 | 1 | printing (cups.service masked) |
| libdata-dump-perl | 1.25-1 | 1.28-1 | 1 | perl lib |
| jpeg-xl | 0.11.2-5.1 | 0.13.0-1 | 1 | image codec (fixed in current kali-rolling) |
| libnfs | 5.0.2-1.1 | 5.0.2-2 | 1 | NFS client lib |
| qt6-declarative | 6.11.2+dfsg-4 | 6.11.2+dfsg-5 | 1 | Qt6 |
| zbar | 0.23.95-3 | 0.23.95-4 | 1 | barcode lib |
| libzstd | 1.5.7+dfsg-4 | 1.6.0+dfsg-0.4 | 1 | compression (case export) |
| vim | 2:9.2.0858-1 | 2:9.2.1417-1 | 1 | editor |

## CISA KEV hits

| CVE | Package | Our version | Tracker status (sid) | KEV (added) | EPSS (pct) | Assessment |
|---|---|---|---|---|---|---|
| CVE-2026-3909 (Skia OOB write) | webkit2gtk (`libwebkit2gtk-4.1-0`) | 2.52.6-1 | resolved, fixed 2.54.0-1 (sid has 2.54.4-1) | Google Skia, 2026-03-13 | 0.0252 (85.4th) | Fixable upstream, but **not in Kali yet**. Exploitation needs attacker HTML in a WebKitGTK view. Studio shows only its own bundle under `script-src 'self'`, with navigation locked to the backend origin. Other WebKitGTK consumers in the image (e.g. help viewers, mail previews) may render remote HTML. Guideline §7.4: KEV → 48 h. Upgrade as soon as Kali ships ≥ 2.54.0, and until then record a time-boxed exception (see review H-2). |
| CVE-2023-5217 (libvpx VP8 heap overflow) | firefox-esr | 153.8.0esr-2 | open, urgency *unimportant* (Debian builds Firefox with system libvpx, fixed separately) | Chromium libvpx, 2023-10-02 | 0.4901 (98.9th) | Not affected in practice: the Debian tracker marks Firefox *unimportant* because the system `libvpx` (fixed) is used. No action. |

## Top items to act on

1. **webkit2gtk 2.52.6 → ≥ 2.54.0** (KEV CVE-2026-3909 plus 260 other fixed CVEs). Track Kali. The release gate (grype `--only-fixed --fail-on high`, `debian:unstable`) should already fail on this, so record an exception with an expiry if a release is needed before Kali catches up.
2. **firefox-esr 153.8.0esr → 153.9.0esr** (103 CVEs fixed in sid). Firefox is the main tool for visiting hostile sites. Track Kali, or as an interim measure document the risk in the release notes.
3. **linux 7.2.15-1kali1** (2 826 sid-fixed entries in 7.3.x). Kali kernel cadence: rebuild as soon as Kali publishes 7.3.x. The guest kernel is the VM's main isolation boundary towards the hypervisor (guidelines §8.2).
4. **ffmpeg 7:9.0.2 → 7:9.1-3** (89), **imagemagick** (27), **python-filelock** (27): parsers of untrusted media and libraries of shipped tools.
5. **jpeg-xl CVE-2026-82522**: already fixed in current kali-rolling, so a plain rebuild fixes it.

Raw results (JSON, not committed): `/tmp/sec-out/oscve.json`.
