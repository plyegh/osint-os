<div align="center">

<img src="os/overlay/includes.chroot/usr/share/osint-os/branding/icon-studio-256.png" width="112" alt="">

# OSINT OS

**A Linux system for investigations with public information, hardened and made for virtual machines.**

[Download](https://github.com/plyegh/osint-os/releases) ·
[Install](docs/INSTALL.md) ·
[User guide](docs/GUIDE.md) ·
[Security](SECURITY.md) ·
[한국어](README.ko.md)

</div>

![Start screen of OSINT Studio: pick what you have, such as a photo, a username or a website](docs/design/screenshots/start-en.png)

OSINT OS is based on Kali Linux. Paste a link, a name or an address, or add a file. It looks up public
sources, keeps the evidence and helps you write the report.

## What you get

| | |
|---|---|
| **OSINT Studio** | Desktop app with cases, findings, graph, map, step-by-step guides and reports. English and Korean. |
| **`osint` command** | The same engine in the terminal: `osint run --case demo example.com`. [All commands](docs/contracts/cli.md) |
| **Tools** | Maigret, theHarvester, ExifTool and others, in fixed and checked versions. A searchable catalog lists about 1,960 more. |
| **AI, if you want it** | Claude Code, Codex or your own provider can help with a case. Anything that touches the target needs your approval. [How it works](docs/contracts/ai-gateway.md) |

![Graph of a case: domains, addresses and how they are connected](docs/design/screenshots/graph-en.png)

## Get started

1. **Download** the ISO for your computer and `SHA256SUMS` from [Releases](https://github.com/plyegh/osint-os/releases).

   | Computer | File |
   |---|---|
   | Mac with Apple Silicon (M1 and later) | `osint-os-<version>-arm64.iso` |
   | Intel or AMD PC, Intel Mac | `osint-os-<version>-amd64.iso` |

2. **Check it.** Go on only if the result is `OK`.

   ```sh
   shasum -a 256 -c SHA256SUMS --ignore-missing   # Mac
   sha256sum -c SHA256SUMS --ignore-missing       # Linux
   ```

3. **Create a virtual machine**: Debian 64-bit, 2 CPUs, 4 GB of memory, a 30 GB disk, network **NAT**.
4. **Start it from the ISO** and choose one:
   - **Install OSINT OS (easy)**: asks three questions and encrypts the disk.
   - **Live system**: to try it out. User and password are `osint`. Everything is gone at shutdown.

The [installation guide](docs/INSTALL.md) has the steps for UTM, VirtualBox, VMware and QEMU, and how to update
an installed system without a new ISO.

## Safe by default

- **Quiet.** Checks ask public sources, not the target. Contacting or scanning a target is a separate step that you allow.
- **Closed.** Firewall, AppArmor and a hardened kernel. No service listens on the network.
- **Verifiable.** Every release has checksums, a list of its parts, a vulnerability scan and a proof of where it was built.
- **Clear limits.** No leaked databases, no face recognition, no logging in to accounts of others.

> [!NOTE]
> With the connection **Tor**, only Studio and `osint` use Tor. Firefox shows your real IP address unless you choose
> **Tor only**. See [what others can see](docs/GUIDE.md#3-what-others-can-see).

Details: [every protection and its test](os/overlay/HARDENING.md) · [report a vulnerability](SECURITY.md#reporting-a-vulnerability)

## For developers

[Build and test](docs/BUILD.md) · [Project guideline (Korean)](docs/guidelines.md) · [Contracts](docs/contracts) · [Release notes](docs/releases)

## Credits and licence

OSINT OS is free software under [GPL-3.0-or-later](LICENSE). The tool catalog comes from the
[OSINT stuff tool collection](https://github.com/cipher387/osint_stuff_tool_collection) by cipher387
([notice](data/catalog/NOTICE.md)). The system is based on Kali Linux and Debian. Thanks to the authors of Maigret,
theHarvester, ExifTool, yt-dlp and all other tools, which keep their own licences, and to Trace Labs OSINT VM and
Tsurugi Linux for ideas.
