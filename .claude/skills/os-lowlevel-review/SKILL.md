---
name: os-lowlevel-review
description: "Review OSINT OS low-level system configuration - kernel command line, sysctl, bootloader entries, initramfs/live-boot hooks, systemd units, AppArmor, setuid, sudoers/polkit, nftables. Use when reviewing or red-teaming changes under os/ (our stand-in for kernel/systems-programming skills; we ship the Kali kernel, we do not write one)."
---
# Low-level OS review

We do not write kernel or bootloader code; risk sits in how we configure them. Review each area
against `os/overlay/HARDENING.md` and the self-test ids in `verify/expectations/selftest-required.txt`.

| Area | Where | Look for |
|---|---|---|
| Kernel cmdline | `os/build.sh`, `os/overlay/bootloaders/**` (isolinux + grub) | every boot entry carries the full `HARDEN=` list from `os/build.sh` (`lockdown=integrity`, `init_on_alloc/free`, `slab_nomerge`, `pti=on`, `apparmor=1 security=apparmor`, …), including fallback/safe-graphics entries; BIOS and UEFI entries agree |
| sysctl | `os/overlay/includes.chroot/etc/sysctl.d/` | kptr/dmesg restrict, ptrace scope, unprivileged BPF/userns policy, rp_filter, redirects off; a self-test id for each |
| systemd | `includes.chroot/etc/systemd/`, hooks | no new enabled service that listens; sandboxing (`ProtectSystem`, `NoNewPrivileges`, `PrivateTmp`) on our units; masked units stay masked |
| Privilege | hooks `*permissions*`, sudoers.d, polkit | setuid list equals `verify/expectations/setuid-baseline.txt`; sudo gated behind first-run password; no NOPASSWD wildcards |
| AppArmor | packages + any overlay `apparmor.d/` | enabled on live boots (self-test `apparmor.*`); profiles for our daemons in enforce, none left in `complain` |
| Network | `includes.chroot/etc/nftables.conf`, `osint-lan-prefixes.service` | default deny inbound; LAN/link-local/metadata egress deny for `osint-ai`; IPv6 parity |
| Shell | every `*.sh`, hooks | `shellcheck` clean, `set -euo pipefail`, quoted vars, no `eval`, no unpinned downloads |

## Method
1. `git diff <prev-RC>..HEAD -- os/` and read every changed file fully.
2. For each change, name the self-test or static check that proves it; missing proof is a finding.
3. Run `shellcheck` on changed shell files.
4. Finding format: `file:line | area | severity | why | fix | owner (② build or ③ hardening)`.
