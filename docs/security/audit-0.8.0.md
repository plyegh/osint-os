# Audit for 0.8.0: what the image needs, and what was still weak

Made 2026-12-25 on `osint-os-0.7.0-rc3-amd64.iso` (1,384 packages). Package dependencies were calculated with apt on the package status of that
image; sizes are `Installed-Size` in MB. **Nothing here was seen in a booted system yet**: see "To check in a virtual machine".
Paths below `usr/` and `etc/` are in `os/overlay/includes.chroot/`.

## Size

| | 0.7.0-rc3 | 0.8.0 |
|---|---|---|
| Packages | 1,384 | 1,268 (122 fewer, 6 more; the two new tools are not packages) |
| Installed size | 3,171 MB | 2,913 MB (packages removed 274, added 16) |
| Files left out of kept packages | | about 3,720 files, 80 MB: MathJax and atril's EPUB part, Babel languages other than English and Korean |
| Compressed file system | 1,133,473,792 bytes | 1,034,403,840 bytes measured without the additions (99 MB less, same settings); about 1,051 MB with the OCR languages (7.8) and the two tools (9.0) |
| ISO | 1,545,285,632 bytes | not built; expected about 1,463 MB (82 MB less) |

## Packages removed

"forbid": also leaves installed systems, and the self-test fails when it comes back. "image": only left out of the image.
The list with the same groups is `usr/lib/osint-os/removed-packages.txt`; hook `0905` removes, and the build stops when apt would remove more.

### Attack surface

| Package | MB | Reason |
|---|---|---|
| dnsmasq-base (forbid) | 1.3 | DHCP and DNS server that NetworkManager starts for a shared connection. This system shares none |
| kali-tweaks (forbid) | 0.2 | Its menu undoes our settings: weak TLS and SSH, HTTP mirrors, more package sources |
| kali-grant-root (forbid) | 0.0 | Root rights without a password for a group |
| lightdm-gtk-greeter-settings (forbid) | 1.0 | A settings window that runs as root |
| gvfs-backends, gvfs-fuse | 1.7 | Network folders, phones and cameras in the file manager; brings Samba, NFS, MTP, PTP parsers (about 37 MB) |
| ppp, mobile-broadband-provider-info | 1.6 | Dial-up and PPPoE; `pppd` runs as root |
| cron, cron-daemon-common, liblockfile-bin, liblockfile1 | 0.3 | A root daemon without a job (timers do all of them); set-gid `crontab` and `dotlockfile` |
| plocate | 0.6 | Set-gid; leaves out `/home`, so it finds nothing of the user |
| gstreamer1.0-libav, ffplay | 1.0 | Second way into the codecs; Studio shows video with the other GStreamer plugins, tools use `ffmpeg` |
| command-not-found, apt-file, apt-listchanges, reportbug | 1.3 | Hooks that parse or download at every apt run; mail to Debian |
| sn0int, gitleaks | 27.5 | Not used by a module or the menu; sn0int runs downloaded scripts |
| tmux, vim-tiny, vim-common, wget, xclip, jq, sqlite3, perl-tk, easy-rsa, alsa-tools, lm-sensors, manpages-utils | 20.1 | Second copies (nano, mousepad, curl; the engine has its own SQLite) or used by nothing |
| thunar-volman | 0.9 | Automatic mounting, which is off |
| xfce4-clipman-plugin | 0.1 | Clipboard history: can write copied text to the disk |

### Size and order

| Package | MB | Reason |
|---|---|---|
| tor-geoipdb | 26.1 | Countries of relays: only for relays and country rules |
| onboard-data | 24.9 | Word prediction of the on-screen keyboard; the keyboard itself stays |
| desktop-base, kali-desktop-base | 20.9 | Pictures of Debian; ours are used |
| gnome-icon-theme, tango-icon-theme | 26.1 | No menu entry loses its picture. Two names are only there (`gnome-fs-trash-empty`, `emblem-desktop`) |
| libgtk-4-bin, qt6-wayland | 14.1 | Demo programs; Wayland for Qt (the desktop is X11) |
| fonts-droid-fallback, xfonts-100dpi, xfonts-75dpi, xorg | 14.8 | Noto fonts cover them; `xorg` is an empty package |
| 15 xfce4-*-plugin | 9.1 | Not in our panel |
| ncurses-term, krb5-locales, debian-faq, doc-debian, live-boot-doc, live-config-doc | 6.2 | Unused terminals and texts |
| tesseract-ocr-cym | 2.1 | Welsh; no module asks for it |

### Libraries that go with them (54 packages, 72 MB)

samba-libs 26.4, libqt6quick6 8.9, libqt6qml6 6.9, libgphoto2 (three packages) 6.9, libsdl3-0 3.4, x11-apps 2.4,
libqt6waylandcompositor6 2.4, and 45 smaller ones.

### Added

tesseract-ocr-jpn, -chi-sim, -chi-tra, -rus, -ukr, -ara, version 1:4.1.0-2, 16 MB (7.8 MB to download). Language data, no program.
No entry for `tesseract-lang` in the Debian tracker or OSV, none for tesseract in CISA KEV (2026-12-25).

## Looked at and kept

| Package | MB | Reason |
|---|---|---|
| libllvm22, mesa-libgallium | 193 | Graphics of X and WebKit depend on it |
| git | 49.8 | Optional tool gitcolombo |
| cpp-16 | 41.5 | `x11-xserver-utils` depends on it (`xrdb`) |
| speech-dispatcher, libflite1, orca, onboard | 76 | Screen reader and on-screen keyboard |
| fonts-noto-* | 131 | Korean, Japanese, Chinese, Arabic and other writing |
| intel-microcode, amd64-microcode, xserver-xorg-video-intel, wpasupplicant | 31 | Real hardware |
| lvm2, thin-provisioning-tools, tasksel, ifupdown, dhcpcd-base | 8.2 | The installer and encrypted disks |
| libgs10 | 20.0 | Hard dependency of atril, a parser of PostScript: see "Open" |
| ntfs-3g | 1.5 | NTFS sticks; set-uid bit is off |
| xdg-desktop-portal, -gtk | 2.9 | File dialogs of sandboxed programs, WebKit. `fusermount3` keeps its set-uid bit for it |
| keepassxc-full | 31.1 | Password store of the menu |
| python3-cryptography, gnupg, dirmngr | 6.6 | dnspython (DNSSEC); PDF signatures |
| tcpdump, mate-calc, catfish, gnome-disk-utility, pavucontrol | 11.4 | In the menu |
| openssh-client, curl, nano, whois, bind9-dnsutils, traceroute, torsocks | 8.3 | Daily work in the terminal |
| apparmor-utils, apparmor-profiles | 1.0 | Profiles for ping and traceroute |
| debian-archive-keyring | | apt depends on it; its keys no longer count (below) |

## Weaknesses found and fixed

"Not yet seen in a booted system" is true for every row.

| Finding | Fix | Self-test |
|---|---|---|
| `/etc/network/interfaces` could start the network without the firewall; only NetworkManager waited for it. Empty by default (medium) | `networking.service.d/`, `ifup@.service.d/osint-firewall.conf` | `firewall.ifupdown_guard` |
| apt accepted nine Debian keys for every source without `Signed-By` (low) | removed, and kept away by dpkg | `apt.keys` |
| Set-uid root without use: chfn, chsh, gpasswd, newgrp, ssh-keysign; set-gid: crontab, dotlockfile, plocate. 19 files, now 11 (low) | hook `0905` | `fs.setuid` |
| GStreamer's `gst-ptp-helper` could administer the network (file capability) (low) | dpkg path-exclude; no file capability is left | `fs.capabilities` |
| 32-bit system calls: a second way into the kernel; no program in the image is 32-bit | `ia32_emulation=0` in `os/build.sh` | `cmdline.ia32_emulation` |
| 30 kernel modules that a USB stick or an unprivileged socket could load | `osint-blacklist.conf`; the self-test now asks for every module, before only for `dccp` | `modules.*` |
| The LAN could ask for the address of a VPN tunnel by ARP; 10,000 kernel faults allowed | `90-osint-hardening.conf` | `sysctl.net.ipv4.conf.*`, `sysctl.kernel.oops_limit` |
| `uuidd` started on request of any local user | masked | `service.uuidd.*` |
| Nothing checked set-uid files, world-writable paths and password-free groups on a running system | `52-rights.sh` | `fs.*`, `auth.empowered_groups` |

New tools: `osint-codes` and `osint-c2pa` have an allow-list profile without network and home (`etc/apparmor.d/osint-parser`).
From Studio, the AI gateway and the daily check it applies together with the profile there. The review found that the gateway and
the daily check started them under their own profile alone, which allows internet sockets: only the empty network namespace of
bubblewrap stopped traffic. Fixed with `Px -> osint-gatewayd//&osint-parser` and the same for `osint-watch`, seen in Kali's kernel
7.3.7 in a small virtual machine (label, refused sockets, `no_new_privs` set before, stop at the time limit, no denials), not yet
with the real units. For exiftool, ffmpeg, pdftotext and tesseract the empty network namespace is still the only thing that
stops traffic, in all three.

### Second review of the update and the self-test

| Finding | Fix |
|---|---|
| An updated system that kept cron or plocate failed the self-test for good, with advice that would break cron (medium) | `/var/lib/osint-os/kept-packages`, written by the update: INFO for what it names (HARDENING #65). The image stays strict |
| The update did not see jobs in a changed `/etc/crontab` or `/etc/cron.yearly` and dial-up accounts in `/etc/ppp`, and `purge` would have deleted those (medium) | `wanted` looks there; unused packages and libraries are removed, not purged |
| A lost profile was not noticed: the check only saw that the program started (low) | a probe in the place of the program reads the label and asks for a socket |
| Checks said PASS when they had looked at nothing: `find`, `getcap`, `getent`, `systemctl`, `sudo -l`, `nft`, `ip`, `pgrep` or the kernel log without an answer (low) | each asks for something that must be there, else FAIL |
| Debian's keys stayed only for mirrors named `debian.org`, and one entry with a key of its own hid the others in the same file (low) | every entry by itself; the last Release file says whether it is Debian's |
| `migrate.sh` read files of users as root and followed links; one to `/proc` hung the update (low) | read as that user: regular files, no links, with limits for size and time |

World-writable paths: only `/tmp`, `/var/tmp`, `/run/lock`. sudo rules, nftables, USB automount (off) and Firefox policy: read, nothing to change.

## Open, with the reason

| Finding | Reason |
|---|---|
| `osint-net-boot`, `osint-net-resume`: "9.4 UNSAFE" in `systemd-analyze security` | `osint-net` is an AppArmor allow-list already. A mistake here means no network at all, and this could not be tested without a boot |
| `osint-selftest*`: 9.4 | It tests the whole system as root: starts programs as other users, changes AppArmor profiles, reads everything. No input from outside |
| `osint-gatewayd` 8.9, `osint-watch` 6.1 | AppArmor allow-lists; more filters break bubblewrap (written in the units) |
| `osint-autoupdate` 5.0 | Runs package scripts, which need root and a writable system. `osint-lan-prefixes` 2.3 and `osint-secwatch` 1.2 are fine |
| atril still opens PostScript with Ghostscript, a frequent source of holes | Without network and cases (`osint-viewer`). Owner's decision: drop PostScript? |
| polkit: group sudo changes network connections without a password | Every Wi-Fi password would need the administrator password. The firewall and the Tor modes do not depend on it |
| polkit: `empower.rules` of systemd | The group does not exist; making it needs root. `auth.empowered_groups` watches it |
| User namespaces for every program | bubblewrap, Firefox and WebKit need them (HARDENING, open risks) |
| `fusermount3` is set-uid | The document portal needs it |
| Kernel, Firefox, Ghostscript, exiftool behind upstream | As in `audit-0.7.0.md` |

## To check in a virtual machine

1. Verification boot (`osint.selftest=1`): 0 FAIL, all of `verify/expectations/selftest-required.txt`; above all `apparmor.profile.osint-parser`,
   `tools.*.osint-codes`, `tools.*.osint-c2pa`, `tools.*.label` (stacked profiles with the settings of the real units), `osint.media.*`, `fs.*`, no AppArmor denials.
2. Network after the start with NetworkManager; `systemctl status networking` is active; Tor and Tor only connect without `tor-geoipdb`.
3. Desktop: login picture, wallpaper, GRUB picture, panel, menu pictures, trash and a USB stick in Thunar without `gvfs-backends`.
4. Studio plays a video of a case without `gstreamer1.0-libav`; Metadata Cleaner and Firefox open their file dialogs.
5. KeePassXC (Qt without Wayland), onboard without word lists, orca, Hangul input.
6. PDF and DjVu in atril; an EPUB is refused and not left hanging.
7. Fresh installation with encryption, first start, password, `sudo`, `sudo apt update` with Kali's key alone.
8. Update from 0.7.0: cron, ppp and gvfs-backends stay where somebody uses them, and the self-test has no FAIL then.
9. Guest tools of VirtualBox, VMware and QEMU with `ia32_emulation=0`.
