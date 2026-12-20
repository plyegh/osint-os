# Installing OSINT OS in a virtual machine

OSINT OS ships as one live ISO (`osint-os-<version>-amd64.iso`, < 2 GiB). The same ISO runs as a
live system (nothing is kept after shutdown) **or installs itself onto the VM disk**. Installing
takes three answers.

## 1. Download and verify

From the GitHub release: the ISO, `SHA256SUMS` (and optionally the SBOM / scan files).

```sh
sha256sum -c SHA256SUMS --ignore-missing          # macOS: shasum -a 256 -c SHA256SUMS
gh attestation verify osint-os-*.iso --repo plyegh/osint-os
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
| Host integration | shared folders, clipboard and drag-and-drop **off** |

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
  (libvirt / virt-manager: NAT network, no `spicevmc` / `qemu-vdagent` channel, no shared folders.)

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

* The first-login wizard shows the security notes and lets you pick a network mode
  (Direct / Tor / Tor-strict). OSINT Studio starts after it.
* Terminal: `osint doctor` (self-test), `osint case new demo --scope example.com`,
  `osint run example.com`, `osint report --format html`. AI agents: `osint ai setup claude`.
* Updates: `sudo apt update && sudo apt full-upgrade` (Kali rolling), app/tool pins:
  `osint update --check`.
* Security: a weekly security watch ranks known vulnerabilities of the installed packages
  (CISA KEV, EPSS, CVSS/CWE) and tells you what `osint update` fixes: `osint security`.
  See [security-watch.md](security-watch.md).

## 5. Live session instead of installing

Choose **Live system (amd64)**. User `osint`, password `osint` (public; only for the screen
lock). There is no `sudo` until you choose your own password in the first-boot wizard. Nothing
is kept after shutdown unless you export it.

## How this is tested

`verify/install-test.sh ISO` installs the ISO through the shipped easy-install entry onto an
empty QEMU disk (only the three answers above are typed by the test), reboots into the installed
system, unlocks the disk, requires the boot self-test (`OSINT-SELFTEST: PASS`) and runs a CLI
demo as `osint` (`verify/lib/install-demo.sh`). Reports: `verify/reports/`.
