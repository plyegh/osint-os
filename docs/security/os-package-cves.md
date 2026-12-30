# Image packages and known vulnerabilities: OSINT OS 2.0.0

Last look at the tracker: **2026-12-29**, see the next section. The tables below it are from **2026-12-27** and of the 0.9.0 image; they were not made
anew for 2.0.0. The gate of the build has the list of the image itself (`*.gate.txt`).

## Since then (2026-12-29)

New, fixed in Debian, and waiting for Kali:

| Source package | CVE entries | Remark |
|---|---|---|
| perl | 11 | fixed in 5.44.0-4 |
| wpa | 5 | Wi-Fi |
| icu | 1 | Unicode library |
| linux | more than in the table below | mostly bulk entries of the kernel CNA |

Still waiting for Kali: sqlite3 3.55.0 and libimage-exiftool-perl 13.68. Firefox is 153.9.0esr-1 from Debian since 1.0.1 (`os/ahead-of-kali.lock`), so its row below no longer
describes the image, and the KEV exception for 153.8.0esr-2 is no longer used.

## The list of 2026-12-27

Checked **2026-12-27**. Inputs: package list of the 0.9.0 image (amd64, 1,259 binary packages, 815 source packages); Debian Security Tracker, release
`sid`; Kali index of 2026-12-25; CISA KEV 2026.12.23; EPSS of 2026-12-26. 1.0.0 adds and removes no package; check again with its own list before
the release. The arm64 list was not checked.

> **Approximation.** Kali rolling follows Debian testing and sid, and builds some packages itself. *Fixable* means that Debian sid has a newer version with
> a fix, not that Kali has it. 425 of the 815 source packages have no entry in the tracker: many simply without CVEs, some only known to Kali. For
> severities by CVSS, use `*.grype.json` and `*.gate.txt` of the build ([release-gate.md](release-gate.md)).

| | CVE entries | Source packages |
|---|---|---|
| Fixed in sid, in a version newer than ours | 1,364 | 18 |
| of these fixed in Kali already (a rebuild would take them) | 0 | 0 |
| Open in sid, no fix yet | 612 | 119 |

No package in the image is older than the one in Kali, so a rebuild changes nothing today. Of the open entries, Debian calls 341 unimportant and
5 low; 266 have no grade.

## Fixable, by source package

| Source package | Our version | Fixed in sid | CVEs | Highest EPSS | Meaning for OSINT OS |
|---|---|---|---|---|---|
| linux | 7.3.7-1kali4 | 7.3.10-1, 7.3.11-1, 7.3.8-1, 7.3.9-1 | 1174 | 0.013 (CVE-2026-143522) | kernel; Kali has its own and is behind sid. Mostly bulk entries of the kernel CNA |
| firefox-esr | 153.8.0esr-2 | 153.9.0esr-1 | 103 | 0.009 (CVE-2026-147076) | **the browser for hostile sites**: highest exposure. 15 are described as sandbox escapes |
| sqlite3 | 3.54.1-2 | 3.55.0-1 | 29 | 0.016 (CVE-2026-119586) | library of the case database (`libsqlite3-0`; the shell is not in the image) |
| python-aiohttp | 3.14.3-1 | 3.14.5-1 | 17 | 0.008 (CVE-2026-128127) | Kali's `python3-aiohttp`, for Kali tools; Maigret has its own 3.14.5 |
| libclone-perl | 0.51-1 | 0.53-1 | 9 | 0.010 (CVE-2026-151078) | Perl library |
| qt6-base | 6.11.2+dfsg-5 | 6.11.2+dfsg-10, 6.11.2+dfsg-6, 6.11.2+dfsg-8, 6.11.2+dfsg-9 | 8 | 0.004 (CVE-2026-116337) | Qt programs of the desktop |
| sudo | 1.9.17p2-12 | 1.9.17p2-13, 1.9.17p2-14 | 5 | 0.013 (CVE-2026-150135) | sudo_logsrvd, SSSD rules and intercept mode; one entry has no text. Our sudoers were not checked for them |
| glibc | 2.43-9 | 2.43-10, 2.44-7 | 4 | 0.004 (CVE-2026-148716) | C library |
| starlette | 1.10.0-1 | 1.11.2-1 | 3 | 0.011 (CVE-2026-155725) | Kali's package; the app has its own 1.11.2 |
| game-music-emu | 0.6.5-1 | 0.6.6-1 | 2 | 0.005 (CVE-2026-151647) | media codec |
| pango1.0 | 1.58.2-1 | 1.58.3-1 | 2 | 0.006 (CVE-2026-147323) | text layout |
| python-multipart | 0.0.34-1 | 0.0.37-1 | 2 | 0.007 (CVE-2026-149228) | Kali's package; the app has its own 0.0.37 |
| curl | 8.24.0~rc2-1 | 8.24.0~rc3-1 | 1 | 0.008 (CVE-2026-125700) | command and library |
| djvulibre | 3.5.30.1-3 | 3.5.30.1-4 | 1 | 0.003 (CVE-2026-149829) | document parser |
| glib2.0 | 2.90.2-1 | 2.90.3-1 | 1 | 0.009 (CVE-2026-140063) | desktop library |
| libimage-exiftool-perl | 13.55+dfsg-1 | 13.68+dfsg-1 | 1 | 0.113 (CVE-2026-151084) | **reads collected files**. CVE-2026-151084 runs code from metadata when tags are *copied*; our module only reads, and it is confined |
| libnet-ssleay-perl | 1.96-2 | 2.00-1 | 1 | 0.007 (CVE-2026-92292) | Perl library |
| librabbitmq | 0.18.1-1 | 0.18.2-1 | 1 | - | message queue client library |

## Open without a fix

Source packages with more than three entries that are not "unimportant": ffmpeg 65, busybox 26, linux 20, perl 10, bluez 9, krb5 8, poppler 8, libxml2 7, wpa 7, git 6, libsndfile 6, openjpeg2 6, avahi 5, expat 5, lmdb 5, samba 5, sqlite3 5, libtirpc 4, python3.14 4.

ffmpeg, poppler and openjpeg2 parse collected files. Our modules run ffmpeg and poppler in a sandbox without a network ([deps.lock.md](deps.lock.md)). Highest EPSS among the open entries
that are not "unimportant": 0.033.

## CISA KEV

| CVE | Package | State | Assessment |
|---|---|---|---|
| CVE-2023-5217 (libvpx, VP8), EPSS 0.490 | firefox-esr 153.8.0esr-2 | open in the tracker, "unimportant" | false positive: Debian builds Firefox with the system `libvpx12`, which is 1.17.0-1 here and has the fix. Accepted for this one version ([exceptions.md](exceptions.md)); not used since 1.0.1, which has 153.9.0esr-1 with an exception of its own |

## What to do

1. **firefox-esr 153.9.0esr-1**: done in 1.0.1, from Debian (`os/ahead-of-kali.lock`, [deps.lock.md](deps.lock.md)). Take the line out when Kali has it.
   Its exception for CVE-2023-5217 ends on 2027-01-11 ([exceptions.md](exceptions.md)).
2. **libimage-exiftool-perl 13.68**: take it as soon as Kali has it.
3. **linux 7.3.11**: rebuild when Kali has it.
4. **sqlite3 3.55.0, perl 5.44.0-4, wpa, icu**: the same.
