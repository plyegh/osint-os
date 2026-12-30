# Installing OSINT OS in a virtual machine

Korean: [INSTALL.ko.md](INSTALL.ko.md)

OSINT OS ships as one live ISO per CPU type (< 2 GiB each): `osint-os-<version>-amd64.iso` for
Intel/AMD PCs and Intel Macs, `osint-os-<version>-arm64.iso` for **Apple Silicon Macs (M1 and later)**
and other 64-bit Arm hosts. The ISO runs as a
live system (nothing is kept after shutdown) **or installs itself onto the VM disk**. Installing
takes three answers.

## 1. Download and verify

From the GitHub release: the ISO, `SHA256SUMS` (and optionally the SBOM / scan files).

```sh
sha256sum -c SHA256SUMS --ignore-missing          # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
```

The checksum shows that the file arrived complete. Who built it is shown by the build attestation. With the
[GitHub program `gh`](https://cli.github.com), signed in, and your file name and version:

```sh
gh attestation verify osint-os-<version>-amd64.iso --repo plyegh/osint-os \
  --signer-workflow plyegh/osint-os/.github/workflows/build-iso.yml --source-ref refs/tags/v<version>
```

Windows (PowerShell): `Get-FileHash osint-os-*.iso -Algorithm SHA256` and compare with
`SHA256SUMS`. Use the ISO only if the hash (and, if you can run `gh`, the attestation) matches.

## 2. Create the VM

| Setting | Value |
|---|---|
| Type | Linux, Debian 64-bit (Debian 12/13) |
| CPU / RAM | 2+ vCPU, 4 GiB RAM (8 GiB for OSINT Studio + AI agents) |
| Disk | **30 GiB or more** (new, empty virtual disk) |
| Firmware | BIOS or UEFI both work (Secure Boot off) |
| Network | **NAT** (not bridged) |
| Host integration | shared folders and drag-and-drop **off**; clipboard: your choice in UTM and virt-manager ([below](#copy-and-paste-with-your-computer)), **off** elsewhere |

* **VirtualBox**: New → name `OSINT OS`, ISO image = the ISO, type Linux / Debian (64-bit), tick
  **"Skip Unattended Installation"** (VirtualBox's own unattended install does not know this
  ISO) → 4096 MB, 2 CPUs → 30 GB disk → Finish. Then
  `VBoxManage modifyvm "OSINT OS" --clipboard-mode disabled --drag-and-drop disabled`.
  Guest Additions are not needed and cannot load (kernel lockdown).
* **VMware Workstation / Fusion**: New VM → "I will install the operating system later" →
  Linux / Debian 12.x 64-bit → 30 GB disk → Customize Hardware: CD/DVD = the ISO, Network = NAT.
  Add to the `.vmx`: `isolation.tools.copy.disable = "TRUE"`, `isolation.tools.paste.disable = "TRUE"`,
  `isolation.tools.dnd.disable = "TRUE"`, `isolation.tools.hgfs.disable = "TRUE"`.
* **QEMU / KVM**:
  ```sh
  qemu-img create -f qcow2 osint-os.qcow2 30G
  qemu-system-x86_64 -enable-kvm -m 4096 -smp 2 -drive file=osint-os.qcow2,if=virtio \
    -cdrom osint-os-<version>-amd64.iso -boot d -nic user,model=virtio-net-pci -vga virtio
  ```
  (libvirt / virt-manager: NAT network, no shared folders. For copy and paste with your computer: *Add Hardware* →
  *Channel* → `com.redhat.spice.0`, type `spicevmc`; without that channel it is not possible.)

### Mac: UTM (Apple Silicon: M1 and later)

Use the **arm64** ISO. The amd64 ISO only runs under slow CPU emulation on these Macs.

1. UTM → **+** → **Virtualize** (not *Emulate*) → **Linux**.
2. Leave **Use Apple Virtualization** *off* (the QEMU backend is the tested one), leave *Boot from
   kernel image* off, and choose the arm64 ISO as **Boot ISO Image**.
3. Memory **4096 MiB** or more (8192 with OSINT Studio + AI agents), CPU cores **4**.
4. Storage **40 GiB**.
5. Shared directory: **none**.
6. Before the first start, open the VM's settings: *Network* → **Shared Network** (NAT);
   *Sharing* → directory share **none**; clipboard sharing **on** if you want to copy and paste between the Mac and
   OSINT OS ([below](#copy-and-paste-with-your-computer)), otherwise **off**.
7. Start the VM and follow section 3. After the install, clear the ISO from the VM's CD/DVD drive
   if it boots into the ISO menu again.

### Copy and paste with your computer

Works in UTM and virt-manager and needs two switches; both are off or closed until you want it:

1. In the settings of the VM, while it is shut down: UTM → *Sharing* → **Enable Clipboard Sharing** (virt-manager: the
   channel above). Leave directory sharing at **None**.
2. In OSINT OS: the setup at the first login asks. Later: menu **OSINT OS → Clipboard sharing**. Turning it on needs your
   password, turning it off does not. It works at once and stays as you set it after a restart (a live system forgets it).

Copy with Cmd+C on the Mac, with Ctrl+C / Ctrl+V in OSINT OS (terminal: Ctrl+Shift+C / Ctrl+Shift+V). Text and pictures go
both ways; files do not.

While it is on, programs in OSINT OS can read what you copy on the Mac, passwords too, and the Mac sees what you copy
here. Turn it off for work where that matters, for example when you open files you do not trust.

A `spice-vdagent` that you installed yourself on 1.0.1 or older is taken over by the update to 1.1.0 and is **off**
afterwards: turn it on in the menu.

### arm64

The arm64 image is UEFI only. Its kernel command line has the same policy as amd64, with the arm64
spellings (`kpti=1`, `ssbd=force-on`) and without the x86-only parameters.

## 3. Install (easy)

1. Start the VM. In the boot menu choose
   **Install OSINT OS (easy: encrypted disk, 3 questions)** (BIOS menu: second entry;
   UEFI menu: below the live entries, hotkey `e`).
2. **Password for user `osint`** (twice). Use 12+ characters; it is also your `sudo` password.
3. **Disk-encryption passphrase** (twice). You type it at every boot; if you lose it, the data
   on the disk is gone. It can be the same as the user password, but a different one is better.
4. **"Write the changes to disks and configure LVM?"** The installer shows the disk it is about to
   erase (the VM's empty virtual disk). Choose **Yes**.
5. Wait (5-15 minutes with hardware virtualization). The VM reboots by itself. Remove the ISO
   from the virtual CD drive if the VM boots into the ISO menu again.
6. Type the disk passphrase, then log in as **`osint`** with your password.

What the easy install sets up, without asking:

* English UI, US keyboard, Korean locale also generated, clock in UTC, hostname `osint`;
* user `osint` (uid 1000) with password-protected `sudo`, no root account;
* the whole first disk (never the USB stick the installer runs from) as LUKS-encrypted LVM;
* **no network during the install**: everything comes from the ISO, nothing is downloaded;
* GRUB with the same hardened kernel command line as the live system;
* APT source: `https://kali.download/kali` (Kali's official HTTPS CDN) (signed by the Kali archive key) only;
* the user is *not* put in `adm`, `dialout`, `vboxsf`, `wireshark` or `kali-trusted`; home 0700.

Want to choose the disk layout, language or user name yourself? Use **Start installer (manual)**
instead. Keep the user name `osint`: the network/AI helpers are set up for that user. Every
install from this ISO, easy or manual, gets the hardening listed above
(`/usr/lib/osint-os/postinstall`).

## 4. First steps

* The first-login wizard asks for the language and the connection (Direct / Tor / Tor only; in a live
  session for a password, too). In a VM with a SPICE port (UTM, virt-manager) it also asks about copy and paste. OSINT Studio starts after it.
* Korean input: right Alt (on a Mac the right Option key), the Hangul key or Shift+Space, once you chose Korean in the wizard. In an
  English session only the Hangul key switches. The Caps Lock or globe key of the Mac does not reach OSINT OS as a language key.
* The user guide (backup, what others can see, PDF, help) is in the OSINT OS menu and in Studio under
  Settings, About. It works offline: [GUIDE.md](GUIDE.md), Korean: [GUIDE.ko.md](GUIDE.ko.md).
* Terminal: `osint doctor` (self-test), `osint case new demo --scope example.com`,
  `osint run example.com`, `osint report --format html`.
* AI, if you want it: open a case in Studio, press **AI** and choose Claude Code or Codex; in a terminal `osint ai claude`.
  The program is downloaded at the first start. Claude Code needs a paid Claude plan or an Anthropic Console account, and neither
  works with *Tor only*: [AI.md](AI.md).
* Updates: the system looks for security updates of Kali every day; install them with **Updates** in the menu
  or `osint update`. `osint update --check` only shows them.
* A new OSINT OS version, without reinstalling: section 5.
* Security: a weekly security watch ranks known vulnerabilities of the installed packages
  (CISA KEV, EPSS, CVSS/CWE) and tells you what `osint update` fixes: `osint security`.
  See [security-watch.md](security-watch.md).

## 5. Update an installed system to a new OSINT OS version

When a release has an update bundle (`osint-os-update-<version>.tar.gz`), an installed system goes to
that version without a new ISO: cases, settings and API keys stay. A bundle updates
exactly one version, the one it was built from. The release page says which. For 2.0.0 that is 1.0.1: the bundle
brings the steps of all versions in between along, and those are not installed one by one. From 1.1.0 to 1.7.0 you need a bundle that was built from your version. On any other version it stops before it changes anything
and names the version it needs. If you are further behind, apply the bundles one after the other.

1. Take a VM snapshot, if your VM program has them.
2. Download the bundle inside the VM. Copy its SHA-256 from the release page.
3. Close OSINT Studio. When updating 0.3.0, the network mode must be *Direct* for this step.
4. In a terminal (one command; put your file name and the published SHA-256 at the end):

   ```sh
   sudo bash -c 'set -eu; d=$(mktemp -d /root/osint-update.XXXXXX); trap "rm -rf $d" EXIT; cp -- "$1" "$d/b.tgz"; echo "$2  $d/b.tgz" | sha256sum -c --quiet -; tar -C "$d" --no-same-owner -xzf "$d/b.tgz"; bash "$d"/osint-os-update-*/apply.sh ${3:-}' update ~/Downloads/osint-os-update-2.0.0.tar.gz PUT-THE-PUBLISHED-SHA256-HERE
   ```

   Add ` --check` at the very end to see what would change; nothing is changed then.
5. Restart the VM. `osint --version` shows the new version, `osint doctor` checks the system.

Why this long command: it copies the bundle to a directory that only root can change, compares the
SHA-256 *there* and starts the update from there. With "check, unpack, sudo" in your home directory,
any program running as you could swap the script in between. `apply.sh` refuses to run from a
directory that other users can change. The bundle has no signature of its own. Its origin is proven like
that of the ISO: check it with the `gh attestation verify` command of section 1 on a computer that has `gh`, then
use the SHA-256 of that same file in the command above.

What it does:

* installs new packages from Kali's signed archive, replaces system files and the app, and removes
  packages that the release no longer contains. It stops before changing anything if that removal
  would also take a program you installed;
* **keeps** every file under `/etc` that you changed yourself, lists it, and puts the new version next to it
  (`*.dpkg-dist`) for you to merge. Changed files of a package that goes stay, too;
* leaves programs that OSINT OS no longer needs but that you use (cron, for example), says which ones and why, and
  writes it to `/var/lib/osint-os/kept-packages`. `osint doctor` shows them as information, not as a fault;
* puts the old version back if a step fails, also after a power cut (run the same command again; libraries
  that Kali upgraded together with a new package stay upgraded). Old packages are removed last, when the
  new version is complete and verified; if only that fails, run the command again;
* if the old version cannot be put back completely (for example, the disk is full), it says so and keeps its backup:
  free some space and run the same command again. Keep the downloaded bundle until the update is finished;
* stops when Kali would change the Python version together with a new package: then use the new ISO;
* needs about 1.2 GB of free space for the time of the update; it checks this first and says so;
* respects packages you put on hold: they stay as they are;
* brings fixed Python libraries of the app along (since 1.0.0). A new version of the AI command line programs
  (Claude Code, Codex) comes only with a new ISO;
* refuses live sessions (use the new ISO), other versions, and older versions.

Download: nothing for 0.4.0 to 0.5.0 and the versions after it, about 35 MB for 0.3.0 to 0.4.0 (23 MB package lists, 12 MB packages; 0.2.0 to 0.3.0 needed
about 85 MB, 75 MB of it package lists). The update to 1.1.0 downloads a few small packages (clipboard sharing, the
terminal in Studio, Korean input in the terminal) and the package lists, so it needs the network; so does a later bundle that updates 1.0.1. A bundle without new packages needs no network at all.

## 6. Live session instead of installing

Choose **Live system**. User `osint`, password `osint` (public; only for the screen
lock). There is no `sudo` until you choose your own password in the first-boot wizard. Nothing
is kept after shutdown unless you export it.

## 7. Known limits

* **Firefox ESR** 153.9 with Mozilla's security fixes is in the ISOs since 1.0.1. A system updated from an earlier version
  keeps its Firefox until Kali has 153.9; the daily check shows that update when it arrives. Until then open unknown
  sites there only inside the virtual machine.
* Update bundles have no signature of their own: compare the SHA-256 and check the attestation (section 1).

## How this is tested

`verify/install-test.sh ISO` installs the ISO through the shipped easy-install entry onto an
empty QEMU disk (only the three answers above are typed by the test), reboots into the installed
system, unlocks the disk, requires the boot self-test (`OSINT-SELFTEST: PASS`) and runs a CLI
demo as `osint` (`verify/lib/install-demo.sh`). Reports: `verify/reports/`.
