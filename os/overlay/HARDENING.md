# OSINT OS hardening (role ③) — controls, rationale, verification

Everything here lives under `os/overlay/` and is merged by `os/build.sh`:
`includes.chroot/` → variant `includes.chroot` (copied into the chroot **after** packages are
installed, by `rsync -Klr --chown=0:0`, i.e. without modes — hook `0900` fixes modes),
`hooks/` → `config/hooks/live/` (run after live-build's own `normal` hooks, in C sort order).

Every control has a self-test check (`/usr/lib/osint-os/selftest/checks.d/*.sh`, ids below).
Run `sudo /usr/lib/osint-os/selftest/run-all [--json]` (or `osint doctor`); at boot it runs when
the kernel command line contains `osint.selftest=1` (`osint-selftest.service`) and the last line
on the journal **and** `/dev/ttyS0` is exactly `OSINT-SELFTEST: PASS <n>/<m>` or
`OSINT-SELFTEST: FAIL <n>/<m>` (n = PASS results, m = PASS + FAIL; WARNs are listed and counted
in `OSINT-SELFTEST-WARNINGS: <w>` but do not fail the run).

## Controls

| # | Control | Where | Rationale | Check id(s) |
|---|---|---|---|---|
| 1 | Kernel info-leak sysctls: `kptr_restrict=2`, `dmesg_restrict=1`, `perf_event_paranoid=3` | `etc/sysctl.d/90-osint-hardening.conf` | Deny KASLR/kernel-pointer leaks to exploits. Overrides Kali's `dmesg_restrict=0`. | `sysctl.kernel.*` |
| 2 | Attack-surface sysctls: `unprivileged_bpf_disabled=1`, `bpf_jit_harden=2`, `kexec_load_disabled=1`, `io_uring_disabled=2`, `unprivileged_userfaultfd=0`, `ldisc_autoload=0`, `legacy_tiocsti=0`, `sysrq=0` | same | Common LPE primitives off. | `sysctl.*` |
| 3 | `kernel.yama.ptrace_scope=2` | same | Only root may ptrace: a compromised browser/tool cannot attach to Studio, the keyring or AI CLIs. 1 (descendants only) was rejected because no OSINT workflow needs a user debugger; 3 is irreversible. | `sysctl.kernel.yama.ptrace_scope` |
| 4 | Unprivileged user namespaces **enabled** (`unprivileged_userns_clone=1`) | same | bubblewrap tool sandbox + Firefox content sandbox need them; disabling would make tools run unsandboxed. | `sysctl.kernel.unprivileged_userns_clone`, `sysctl.user.max_user_namespaces` |
| 5 | ASLR, `fs.protected_*`, `suid_dumpable=0`, `core_pattern=\|/bin/false` | same | Standard memory/FS protections; no cores. | `sysctl.*` |
| 6 | Network sysctls: rp_filter, no redirects/source routes, syncookies, log_martians, rfc1337, no forwarding, IPv6 temp addresses (`use_tempaddr=2`), `ip_unprivileged_port_start=1024` | same | Spoofing/MITM resistance; privacy addresses; undoes Kali's "no privileged ports". | `sysctl.net.*` |
| 7 | Kernel cmdline hardening (`slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none debugfs=off pti=on lockdown=integrity apparmor=1 security=apparmor`) | `os/build.sh` (role ②) | Heap/stack hardening, lockdown. List duplicated in `15-kernel.sh` — keep in sync. | `cmdline.*`, `kernel.lockdown`, `kernel.debugfs` |
| 8 | Module blacklist (`install X /bin/false` + `blacklist X`): rare net protocols, rare filesystems, FireWire, Thunderbolt, Bluetooth, `vivid`, `vboxsf`, `vmhgfs` | `etc/modprobe.d/osint-blacklist.conf` | Remove historically buggy, autoloadable code and DMA buses; host shared folders off. squashfs/overlay/iso9660/udf kept (live boot). | `modules.blacklisted_not_loaded`, `modules.blacklist_config` |
| 9 | nftables: input/forward **drop**; only lo, established/related, essential ICMP/ICMPv6 + ND (hop limit 255), DHCPv4/DHCPv6 client replies; rate-limited drop log | `etc/nftables.conf`, hook `0910` enables `nftables.service` | No inbound exposure at all. | `firewall.service`, `firewall.ruleset`, `firewall.input_policy`, `firewall.forward_policy` |
| 10 | Output: always drop `169.254.169.254` / `fd00:ec2::254`; **LAN egress deny** (RFC1918, 100.64/10, 169.254/16, fc00::/7, fe80::/10) except DNS 53 udp/tcp, DHCP 67/547, IPv6 ND/MLD | `lan_policy` chain | Stops pivoting to host/LAN (guidelines §8.2) while NAT'd VMs keep DNS/DHCP. Toggle: `osint-net lan allow\|deny`. Exceptions use `return` so tor-strict still applies. | `firewall.metadata_block`, `firewall.lan_egress` |
| 11 | Tor-strict: only `meta skuid debian-tor` may egress (plus DHCP + ND); TCP → RST, rest → icmpx admin-prohibited | `mode_policy` chain via `osint-net tor strict` | Leak protection (DNS, WebRTC, tools ignoring the proxy). | `firewall.mode` |
| 12 | `osint-net` (root): `status [--json]`, `tor on\|off\|strict`, `lan allow\|deny`; exact-argv whitelist, `set -euo pipefail`, no eval, fixed nft text, flock, atomic `/run/osint-os/net-mode` (`direct`/`tor`, created at boot by tmpfiles) | `usr/lib/osint-os/osint-net`, `etc/tmpfiles.d/osint-os.conf` | Single audited place that changes network posture. | `osint.net_tool`, `osint.net_mode` |
| 13 | sudoers for osint-net: group `sudo` may run **only the 7 documented argv forms**; NOPASSWD only for protection-raising ones (`status`, `status --json`, `tor strict`, `lan deny`); `tor on/off`, `lan allow` need the user's password | `etc/sudoers.d/osint-net` (0440) | A compromised user process cannot silently weaken the firewall. Deliberately stricter than "`osint-net *` NOPASSWD". | `auth.perms.osint-net`, `auth.sudo_nopasswd` |
| 14 | Live user `osint` (uid 1000), hostname `osint`; minimal groups (`audio cdrom dip video plugdev netdev users` + `sudo`); no `adm`, `dialout`, `vboxsf`, `wireshark`, `debian-tor`, `kali-trusted` | `etc/live/config.conf.d/osint.conf`, `usr/lib/live/config/0031-kali-user-setup` | Least privilege. | `auth.user`, `auth.kali_trusted` |
| 15 | Default password `osint`, SHA-512 crypt with fixed salt, reproducible: `openssl passwd -6 -salt osintOSliveUser1 osint` | `0031-kali-user-setup` | Public default, so the fixed salt leaks nothing; the wizard asks to change it. | `auth.default_password` (WARN while default) |
| 16 | sudo **requires the password**: live-config component `9990-osint-hardening` (runs every boot, after `0040-sudo`) rewrites `/etc/sudoers.d/live` to `osint ALL=(ALL:ALL) ALL` + `Defaults use_pty, timestamp_timeout=5, logfile=/var/log/sudo.log, passwd_tries=3` (validated with `visudo -cf`, removed if invalid) | `usr/lib/live/config/9990-osint-hardening` | live-config's default is `NOPASSWD: ALL`. | `auth.sudo_effective`, `auth.sudoers_live`, `auth.perms.live`, `auth.sudoers_syntax` |
| 17 | No passwordless root via polkit/Kali: live-config `policykit` component pre-stamped (skipped) and its rule deleted at boot; `kali-grant-root` sudoers file + pkexec rule **dpkg-diverted** to `*.osint-disabled` (ignored by sudo/polkit); `kali-trusted` emptied | hooks `0930`, `9990-osint-hardening` | `kali-desktop-core` depends on `kali-grant-root` (`%kali-trusted NOPASSWD: ALL`). | `auth.polkit`, `auth.kali_grant_root`, `auth.kali_trusted` |
| 18 | PAM pwquality `minlen=12, minclass=2, maxrepeat=3, dictcheck, usercheck, enforcing` | `etc/security/pwquality.conf.d/90-osint.conf`, hook `0910` | Applies to the wizard's password change. | `auth.pwquality_pam`, `auth.pwquality_minlen` |
| 19 | umask 027 (`login.defs` UMASK + `/etc/profile.d/osint-umask.sh`; Debian's common-session runs pam_umask) | hook `0910` | Case data not world-readable. With `USERGROUPS_ENAB yes` pam_umask yields 007 for private groups — still no "other" access. | `auth.umask` |
| 20 | AppArmor enabled (`apparmor.service`, cmdline); **enforce**: `system_tor` (Tor package, `AppArmorProfile=-system_tor`), `ping`, `traceroute`, `avahi-daemon`, `dnsmasq` (switched from complain by hook `0920`) | hook `0920` | Confine privileged / network-facing binaries we ship. | `apparmor.enabled`, `apparmor.service`, `apparmor.profiles`, `apparmor.tor`, `apparmor.ping`, `apparmor.traceroute` |
| 21 | Services masked (`/dev/null` links, also when not installed): ssh(.socket), xrdp(-sesman), avahi-daemon(.socket), cups(.socket/.path/-browsed), bluetooth, ModemManager, rpcbind(.socket), systemd-coredump.socket; Tor installed but **not started at boot** | hook `0910` | No listening services (CLAUDE.md rule 5). | `service.*`, `service.sshd`, `service.tor`, `net.listeners` |
| 22 | sshd drop-in (if ever unmasked): no root, no passwords, listen 127.0.0.1 only; overrides Kali's `1165-fix-openssh-server` because `sshd_config.d` is read first | `etc/ssh/sshd_config.d/90-osint.conf`; live-config `openssh-server` component pre-stamped | Defence in depth. | `service.sshd`, `net.listeners` |
| 23 | Core dumps off: `* hard core 0`, `DefaultLimitCORE=0` (system+user managers), coredump `Storage=none`, `core_pattern=\|/bin/false` | `etc/security/limits.d`, `etc/systemd/{system,user,coredump}.conf.d` | Secrets/case data never hit disk. | `coredump.*` |
| 24 | journald `Storage=volatile`, `ForwardToSyslog=no`, 64M cap | `etc/systemd/journald.conf.d/90-osint.conf` | Logs stay in RAM. | `privacy.journald` |
| 25 | NetworkManager: Wi-Fi scan MAC randomisation, `wifi.cloned-mac-address=random`, `ethernet.cloned-mac-address=stable` (per network; NM's secret key is new every live boot), `ip6-privacy=2`, no DHCP hostname, connectivity checks off | `etc/NetworkManager/conf.d/90-osint-privacy.conf` | Device/identity tracking resistance. | `privacy.nm.*` |
| 26 | systemd-resolved (if installed): LLMNR/mDNS off | `etc/systemd/resolved.conf.d/90-osint.conf` | No LAN listeners. | `net.listeners` |
| 27 | APT `APT::Sandbox::Seccomp "true"`; sources must be HTTPS (`https://http.kali.org/kali`, written by live-build from `--mirror-binary`) | `etc/apt/apt.conf.d/90osint-hardening` | Sandboxed download methods; TLS + signatures. | `apt.seccomp`, `apt.sources`, `apt.sources_kali` |
| 28 | No build leftovers: no `/etc/apt/apt.conf.d/*proxy*`, no `Acquire::*::Proxy`, no CAs in `/usr/local/share/ca-certificates`, no `*_proxy=` in environment/profile/pip/wget/curl configs, no `127.0.0.1:3142` — **fails the build** | hook `zz-osint-final-assert` (+ runtime) | Build-time trust must not ship. | `apt.no_build_proxy`, `apt.no_extra_ca` |
| 29 | Firefox ESR policy at `/etc/firefox-esr/policies/policies.json` (Firefox's `SysConfD` = `/etc/<MOZ_APP_NAME>`, read **first**); Kali's `/usr/share/firefox-esr/distribution/policies.json` (= `/usr/lib/firefox-esr/distribution/`, owned by `kali-defaults-desktop`) is dpkg-diverted and replaced by a symlink to ours. Telemetry/studies/Pocket/sponsored/Suggest/AI chatbot off; HTTPS-Only (user may add exceptions); DoH off (DNS follows system/Tor modes); EME/DRM off; no password saving/form history/autofill; sanitize on shutdown; WebRTC host-IP leak prefs locked; strict ETP; prefetch/speculative connections/predictor locked off; no default-browser check; punycode shown | `etc/firefox-esr/policies/policies.json`, hook `0930` | Private, leak-resistant OSINT browsing that still works (extensions allowed, HTTPS-Only exceptions allowed). Validated against the ESR 153 `policies-schema.json` and the `Preferences` prefix allowlist. | `firefox.policy`, `firefox.policy_distribution` |
| 30 | VM host integration: shared-folder modules blacklisted; clipboard/DnD agents hidden (`kali-vboxclient`, `vboxclient`, `vmware-user`, `spice-vdagent` autostarts get `Hidden=true`; `spice-vdagentd` masked) | hook `0930` | Guidelines §8.2. Host side should also be off (below). | `vm.vbox_clipboard`, `vm.vmware_user`, `vm.spice_vdagent` |
| 31 | First-boot wizard (zenity): security notes, **password change** via `change-password` (drives `passwd` on a pty, so PAM asks for the current password; passwords only via pipes), network mode Direct/Tor/Tor-strict via `sudo -A osint-net` (zenity askpass), `osint ai setup` hint, "don't show again" stamp `~/.config/osint-os/firstboot.done` | `usr/lib/osint-os/{firstboot,change-password,askpass}`, `etc/xdg/autostart/osint-firstboot.desktop` | Users must not keep the public password. | `auth.default_password` |
| 32 | XFCE defaults: wallpaper `/usr/share/osint-os/branding/wallpaper.png` (common VM monitor names), panel launchers OSINT Studio / Firefox ESR / terminal (no root-terminal); `osint-studio.desktop`; Studio autostarts after the wizard finished (`$XDG_RUNTIME_DIR/osint-os-firstboot.done`) | `etc/xdg/xfce4/...`, `usr/share/applications/osint-studio.desktop`, `etc/xdg/autostart/osint-studio.desktop`, `usr/lib/osint-os/studio-autostart` | UX. | — |
| 33 | Boot self-test service: `Type=oneshot`, `ConditionKernelCommandLine=osint.selftest=1`, `After=multi-user.target graphical.target nftables apparmor systemd-sysctl systemd-modules-load live-config NetworkManager` (+10 s settle) so the ruleset, profiles, sysctls, the live user and sudoers exist before checking; output → journal + `/dev/ttyS0` | `etc/systemd/system/osint-selftest.service`, hook `0910` | Role ⑬ boot verification. | — |

## Network modes (`osint net` → `sudo /usr/lib/osint-os/osint-net`)

| Command | Firewall | Tor | `/run/osint-os/net-mode` | sudo |
|---|---|---|---|---|
| `status [--json]` | — | — | — | no password |
| `tor strict` | only `debian-tor` may egress | started | `tor` | no password |
| `lan deny` | LAN egress blocked (boot default) | — | — | no password |
| `tor on` | normal | started | `tor` (engine → SOCKS `127.0.0.1:9050`) | password |
| `tor off` | normal | stopped | `direct` | password |
| `lan allow` | LAN egress allowed until reboot | — | — | password |

## Host-side VM settings (document for users)
* VirtualBox: `VBoxManage modifyvm <vm> --clipboard-mode disabled --drag-and-drop disabled`, no shared folders, NAT adapter.
* VMware: in the `.vmx`: `isolation.tools.copy.disable = "TRUE"`, `isolation.tools.paste.disable = "TRUE"`, `isolation.tools.dnd.disable = "TRUE"`, `isolation.tools.hgfs.disable = "TRUE"`.
* QEMU/libvirt: no `spicevmc` channel / `qemu-vdagent`, no virtiofs/9p shares, user-mode or NAT network.

## Known trade-offs / open risks
* **lockdown=integrity**: only signed modules load (Debian kernel modules are signed); DKMS
  modules such as VirtualBox Guest Additions will not load; `/dev/mem`, kprobes-based
  tracing, hibernation and unsigned kexec are blocked.
* **User namespaces enabled** for bubblewrap / Firefox sandboxes: a kernel userns bug is
  reachable by unprivileged code. AppArmor's `apparmor_restrict_unprivileged_userns` +
  `bwrap-userns-restrict` profile is a possible future tightening (needs kernel support + testing).
* **ptrace_scope=2**: `gdb`/`strace` need sudo; Firefox's crash reporter cannot collect dumps (telemetry is off anyway).
* **io_uring disabled** system-wide: software that requires io_uring fails (falls back in most cases).
* **Firefox is not AppArmor-confined** (the `apparmor-profiles` extra profile conflicts with the
  browser's own seccomp/userns sandbox and with apparmor's unconfined naming profile); we rely
  on Firefox's sandbox + policy. Sanitize-on-shutdown clears history: OSINT evidence must be
  captured through Studio.
* **ping/traceroute profiles** were complain-mode upstream; enforcing them may break unusual
  options — selftest only WARNs if they are not enforced, so ⑬ can report regressions.
* **LAN egress deny still allows port 53** to private addresses (needed for NAT resolvers).
* **tor-strict blocks APT and the AI providers** unless they are configured to use Tor.
* Boot-cmdline editing (`live-config.nocomponents`, removing `apparmor=1`) at the boot menu
  bypasses live-config/LSM controls — physical/console access is out of scope; the selftest detects it.
* `apparmor-profiles-extra` is **not in the Kali archive** (see report to role ②).
