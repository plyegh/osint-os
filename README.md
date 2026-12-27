# OSINT OS

**A hardened, verifiable, VM-first OSINT Linux distribution.** OSINT OS is a Kali-rolling live
ISO built around its own investigation engine (`osint` CLI), a graph-based desktop app
(**OSINT Studio**) and a policy-guarded AI agent gateway (MCP), plus a curated, pinned set of
open-source OSINT tools. Security outranks every other goal: passive by default, no listening
services, reproducible and attested releases.

> 한국어 요약: OSINT OS는 Kali rolling 기반의 **보안 우선 · 검증 가능한 · VM 전용 OSINT 라이브 배포판**입니다.
> 자체 엔진(`osint` CLI), 그래프 GUI(OSINT Studio), 정책 게이트웨이를 거치는 AI 에이전트(MCP),
> 그리고 버전·해시가 고정된 외부 도구를 제공합니다. 기본은 passive, 리스닝 서비스 없음, 릴리스는
> SHA-256 + 빌드 출처 증명(attestation)으로 검증합니다. 아래 "Verify" 절차를 꼭 거친 뒤 VM에서
> NAT 네트워크로 부팅하세요. 기본 계정 `osint` / `osint` — 첫 부팅 마법사에서 비밀번호를 바꾸세요.

| Key findings | A report | Deleting an item |
|---|---|---|
| ![findings](docs/design/screenshots/findings.png) | ![report](docs/design/screenshots/report.png) | ![remove](docs/design/screenshots/remove.png) |

한국어 문서: [설치 설명서](docs/INSTALL.ko.md), [사용 설명서](docs/GUIDE.ko.md) · English: [installation](docs/INSTALL.md), [user guide](docs/GUIDE.md)

## Features

* **Engine + CLI** (`osint`): entity detection, module runs with explicit `passive` / `direct` /
  `active` levels, cases with an audit trail, graph pivots, Markdown/HTML reports
  ([docs/contracts/cli.md](docs/contracts/cli.md)).
* **OSINT Studio**: local web UI (FastAPI on `127.0.0.1` with a token) in a desktop shell; graph
  view of entities and evidence.
* **AI agents, safely**: Claude Code / Codex CLI / Studio AI talk to `osint-mcp` over stdio only.
  Every call goes through a policy gateway: passive-only by default, active steps need a human
  approval dialog, collected text is wrapped as untrusted data
  ([docs/contracts/ai-gateway.md](docs/contracts/ai-gateway.md)).
* **Tool catalog**: ~1,960 tools parsed from cipher387's *OSINT stuff tool collection*, searchable
  with `osint catalog` / `osint suggest`, enriched with Kali/PyPI/GitHub metadata.
* **Pinned tools**: Kali packages (theHarvester, dnsrecon, gallery-dl,
  waymore, exiftool, yt-dlp, gitxray, …) plus hash-locked Python tools: Maigret preinstalled;
  openSquat, Carbon14, MetaDetective, gitcolombo on demand (`osint tools install <name>`), see
  [installer/tools.lock.json](installer/tools.lock.json).
* **Connection**: direct, Tor (Studio and `osint` only, not Firefox), Tor only (firewall-enforced, `osint net tor strict`).

## Security model (summary)

* Hardened Kali live system: kernel/sysctl hardening, nftables default-drop inbound and LAN
  egress deny, AppArmor, no listening services, sudo with password, private-by-default umask,
  RAM-only logs. Every control and its self-test: [os/overlay/HARDENING.md](os/overlay/HARDENING.md).
* Passive by default; `direct`/`active` modules only through documented gates. No breach-DB
  lookups, no face recognition, no credential use against third parties.
* Collected data is untrusted everywhere (escaped on render, wrapped for LLMs, never executed).
* AI gateway: [docs/contracts/ai-gateway.md](docs/contracts/ai-gateway.md).
* Supply chain: pinned Kali key + live-build-config commit; every Python wheel pinned by
  SHA-256; offline image assembly; integrity manifests (`osint tools verify`); SBOM, scan gate
  and SLSA provenance for every release. Details and reporting: [SECURITY.md](SECURITY.md).

## Download and verify

From the [Releases](https://github.com/plyegh/osint-os/releases) page download
`osint-os-<version>-arm64.iso` (Apple Silicon Macs) or `osint-os-<version>-amd64.iso` (Intel and AMD) and
`SHA256SUMS`, then:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify osint-os-*.iso --repo plyegh/osint-os
```

Boot the ISO only if both succeed.

## Boot it in a VM (recommended)

OSINT OS is designed for a virtual machine with **NAT networking** (the guest cannot reach your
LAN by default, and the host stays out of reach). Give it 2+ vCPUs, 4 GiB RAM (8 GiB for
Studio + AI), no disk needed for a live session. Disable host integration: shared folders,
clipboard and drag-and-drop.

* **VirtualBox**: New VM → Linux / Debian (64-bit) → attach the ISO as optical drive → Network:
  NAT. Then `VBoxManage modifyvm "OSINT OS" --clipboard-mode disabled --drag-and-drop disabled`.
  Guest Additions are not supported (kernel lockdown).
* **VMware Workstation/Fusion**: New VM → Debian 12/13 64-bit → ISO → Network: NAT. Add to the
  `.vmx`: `isolation.tools.copy.disable = "TRUE"`, `isolation.tools.paste.disable = "TRUE"`,
  `isolation.tools.dnd.disable = "TRUE"`, `isolation.tools.hgfs.disable = "TRUE"`.
* **QEMU/KVM**:
  ```sh
  qemu-system-x86_64 -enable-kvm -m 4096 -smp 2 -cdrom osint-os-<version>-amd64.iso \
    -boot d -nic user,model=virtio-net-pci -vga virtio
  ```
  (libvirt: NAT network, no `spicevmc`/`qemu-vdagent` channel, no virtiofs/9p shares.)

### Install it on the VM disk (easy install)

Give the VM a virtual disk of **30 GiB or more**, boot the ISO and pick
**"Install OSINT OS (easy: encrypted disk, 3 questions)"** in the boot menu. The installer only
asks for the password of user `osint`, a disk-encryption passphrase, and to confirm that the
(virtual) disk is erased; everything else is preset and nothing is downloaded. After the reboot,
detach the ISO, type the disk passphrase, log in as `osint`. Step by step (VirtualBox, VMware,
QEMU) and what the installer sets up: [docs/INSTALL.md](docs/INSTALL.md).

### Default credentials (live session)

Live user **`osint`**, password **`osint`** (public default, needed for the screen lock only).
The live session has **no sudo** until you choose your own password: the first-boot wizard asks
for it (PAM-enforced quality: at least 12 characters), then for a network mode. An installed
system uses the password you chose in the installer.

## Build it yourself

On Kali (or in a Kali container) as root:

```sh
sudo apt install live-build debootstrap git gnupg xorriso squashfs-tools python3 python3-venv
sudo ./os/build.sh                       # -> out/osint-os-<version>-amd64.iso (+ .packages, checksums)
./verify/boot-test.sh out/osint-os-*.iso # QEMU boot verification
```

`os/build.sh` stages the application payload with `installer/stage-payload.sh` (reproducible
wheel, hash-checked dependency wheels from PyPI); hook `0500-osint-os-install` installs it
offline inside the image. CI builds the release in the official Kali container pinned by digest
(`.github/workflows/build-iso.yml`). Developer setup and tests:

```sh
cd tools && python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q tests
```

Updating pinned dependencies: `installer/update-locks.sh`, then `installer/audit-locks.sh` and
`python3 installer/check-tools-lock.py`.

## Credits

* **cipher387 / Cyber Detective** for the
  [OSINT stuff tool collection](https://github.com/cipher387/osint_stuff_tool_collection)
  (GPL-3.0); the catalog is derived from it, see
  [data/catalog/NOTICE.md](data/catalog/NOTICE.md).
* **Kali Linux / OffSec** and Debian: base system, packages and live-build configuration.
* Upstream tool authors, among them Maigret (soxoj), openSquat (atenreiro), Carbon14 (Lazza),
  MetaDetective (franckferman), gitcolombo (soxoj), theHarvester, sherlock, ProjectDiscovery,
  OWASP Amass, ExifTool (Phil Harvey), yt-dlp and many more; each keeps its own licence
  (shipped under `/usr/share/osint-os/LICENSES/` and `/usr/share/doc/`).
* Trace Labs OSINT VM and Tsurugi Linux for ideas.

## Licence

OSINT OS is free software: **GPL-3.0-or-later** (see [LICENSE](LICENSE)). Third-party components
keep their own licences.
