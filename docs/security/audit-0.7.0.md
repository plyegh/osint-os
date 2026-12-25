# The first audit (0.3.0) checked again for 0.7.0

Checked 2026-12-25 against the 0.7.0 tree and the packages of `osint-os-0.6.0-rc3-amd64.iso`. "Self-test" names the check that fails
when it comes back. States: **fixed**; **fixed 0.7.0** (new, not yet seen in a booted system); **open** (who, why); **accepted** (reason).
Paths below `usr/` and `etc/` are in `os/overlay/includes.chroot/`.

## Operating system

| # | Finding | State | Where, self-test |
|---|---|---|---|
| H-1 | Tor modes failed, strict -> Tor failed open | fixed 0.4.0 | `etc/apparmor.d/osint-net`, `osint-net`; `osint.tor_strict_works`, `osint.tor_fail_closed` |
| H-2 | AI gateway never started | fixed 0.4.0 | `ai/gatewayd.py`; `osint.gateway` |
| H-3 | Firefox ESR 153.8.0 behind 153.9.0 | **open**, waits for Kali (still 153.8.0esr-2 in the archive on 2026-12-25) | Decision of the owner: wait, or Mozilla's own archive. New: `firefox.age` warns 35 days after the build, or when Kali has a newer one |
| H-3 | exiftool 13.55, CVE-2026-151084 | contained 0.7.0; the fix waits for Kali (13.68) | engine: bubblewrap; Metadata Cleaner, mat2: `osint-metadata`; by hand: `osint-exiftool`; `openers.probe.*` |
| H-3 | Kernel, ffmpeg, Go tools behind upstream | accepted: rebuilt when Kali ships them | release gate |
| H-3 | Release gate has no age limit for waiting items | **open** (role 9, `installer/ci/release-gate.py`) | |
| H-4 | Network mode lost at restart | fixed 0.4.0 | `osint-net-boot.service`; `firewall.mode_persist` |
| M-1 | IPv6 broken by the AI firewall chain | fixed 0.4.0 | `etc/nftables.conf`; `firewall.ai_policy_scope` |
| M-2 | DHCP sent the host name | fixed 0.4.0 | `90-osint-privacy.conf`; `privacy.nm.*`, `verify/checks/check-pcap.py` |
| M-3 | Screen lock bypass by console | fixed 0.4.0 | `os/build.sh`; `auth.tty_autologin` |
| M-4 | "Tor" easy to misread; debsecan and NTP outside Tor | fixed 0.4.0 | `firstboot`; `privacy.no_debsecan_cron`, `privacy.timesync_mode` |
| M-5 | App update bundles unsigned | **open**: needs the owner's key. Since 0.4.0 the bundle is checked and run from a root-only directory | `installer/update/apply.sh`, SECURITY.md |
| M-6 | Self-test misleading, cut at 200 results | fixed 0.4.0 | SKIP and INFO, root report after each boot, cap 5000 and reported |
| M-7 | Updates missed packages and stopped in Tor modes | fixed 0.4.0 | `autoupdate`; `osint.autoupdate_age`, `apt.index_age` |
| M-8 | Opening a folder parsed hostile files | fixed 0.4.0 (plugins, thumbnails off); 0.7.0 adds a profile without case files | `osint-thumbnailer`; `desktop.thumbnailers`, `openers.probe.osint-thumbnailer` |
| L-1 | No Secure Boot, `/boot` not encrypted | accepted: needs the owner's signing key; INSTALL.md says "off" | `kernel.secure_boot` (INFO) |
| L-2 | Loose reverse-path filter | fixed 0.4.0 (nftables) | `firewall.rpf` |
| L-3 | AI user sees the investigator's command lines | **fixed 0.7.0** | own PID namespace, `ai/launch`; `osint.ai_private_pids` |
| L-4 | Unneeded packages and modules | fixed 0.4.0, 0.6.0 | `removed-packages.txt`; `packages.forbidden`, `modules.blacklisted_not_loaded` |
| L-5 | Any USB device accepted | accepted: made for VMs, where the host decides; USBGuard could lock out the keyboard of a real machine. Automount off since 0.4.0 | |
| L-6 | Names left on disk | fixed 0.4.0 (history, locate, recent files); 0.7.0: viewers no longer leave file names in GVfs metadata. **Open**, low: a "clear traces" button, downloads | `privacy.traces` |
| L-7 | haveged, lynis | fixed 0.4.0 | `packages.forbidden` |
| L-8 | Nested user namespaces in the tool sandbox | fixed 0.4.0 | `core/sandbox.py` |
| - | Encryption header of an installed system never read | **fixed 0.7.0** | `disk.encryption` |

## Application

| # | Finding | State | Where |
|---|---|---|---|
| F1 | Race when a case database is made | fixed 0.4.0 | `core/schema.py`: version read again under the lock; case built aside, then renamed |
| F2 | AI could send case data out as a DNS name | fixed 0.4.0; rest accepted: names below a domain in the case scope | `ai/policy.py`, `docs/contracts/ai-gateway.md` |
| F3 | yt-dlp's `allow_generic` reached local services | fixed: the option is gone, the generic extractor is always off | `modules/media/ytdlp.py` |
| F3, F5 | Tools with network share the host's network namespace, so a redirect or a taken-over tool reaches local ports | **open** (role 5): needs a private network per tool (pasta) | nothing listens but Studio (token); `net.listeners` |
| F4 | No limits for tools | fixed 0.4.0 | `core/sandbox.py`: prlimit, tmpfs size, no nested namespaces |
| F5 | A taken-over tool could type into the user's windows (X11) | **fixed 0.7.0** for Studio; AI gateway and daily check never could. **Open**, low: tools started by `osint` in a terminal | `osint-tool` stacked on `osint-studio`; `openers.studio_tools`, `tools.studio.*` |

## Found while checking

| Finding | State |
|---|---|
| **Way out of Studio's AppArmor profile** (medium, 0.6.0 and earlier): Studio may start `open-url` outside its profile, and bash ran the file named in the caller's `BASH_ENV`. Shown with the shipped script | fixed 0.7.0: `bash -p`; `openers.helper_env` |
| Confined programs could write XFCE and GTK settings, by file or over D-Bus. A keyboard shortcut there is a command that runs unconfined | fixed 0.7.0: `deny-persistence`, `deny-escape`; `openers.bus.*` |
| A double click on a downloaded disk image could mount it (kernel file system code), offer to overwrite a disk, or turn a `.desktop` file into a panel button | fixed 0.7.0: hidden; `openers.defaults` |
| A document viewer started from Firefox ran in Firefox's profile, with network | fixed 0.7.0: `osint-firefox` |
| The viewer wrapper of the first 0.7.0 build showed everything when `~/cases` did not exist or the cases were elsewhere; the profiles alone allowed all of `~/cases` | fixed 0.7.0: the namespace starts empty, the profiles close `~/cases`; `openers.box`, `openers.box_case`, `verify/tests/test_open_file.py` |
| File manager: "Open as Root", and image properties and "Set as wallpaper" that parse a downloaded file in unconfined programs | fixed 0.7.0: removed; `desktop.file_manager` |
| Code that takes over a viewer started without the wrapper can still reach `~/cases` through a mount namespace of its own | accepted, low: HARDENING, open risks |
| Viewers can still see the screen and type into other windows (X11). They have no network | accepted until the desktop leaves X11 |

## Not checked again

arm64 start, real hardware, Secure Boot. The 0.7.0 rows were tested without AppArmor in the kernel: profiles compiled with
apparmor_parser 5.0.2 and compared with the file accesses of the real programs, the namespace and the programs run for real.
