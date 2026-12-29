# Build and test

Korean: [BUILD.ko.md](BUILD.ko.md)

## The ISO

On Kali, or in a Kali container, as root:

```sh
sudo apt install live-build debootstrap git gnupg xorriso squashfs-tools python3 python3-venv
sudo ./os/build.sh                         # -> out/osint-os-<version>-amd64.iso (+ .packages, checksums)
./verify/boot-test.sh out/osint-os-*.iso   # boots it in QEMU and reads the self-test
```

`os/build.sh` prepares the application with `installer/stage-payload.sh` (reproducible wheel, dependencies from PyPI
checked by hash). The build hook `0500-osint-os-install` installs it inside the image without network.
Releases are built by [build-iso.yml](../.github/workflows/build-iso.yml) in the official Kali container, pinned by digest.

`verify/run-all.sh ISO` runs the whole check of a live system, `verify/install-test.sh ISO` a new installation.

## The application

```sh
cd tools && python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q tests                  # needs no network
```

The interface of Studio is in `gui/`. After a change run `npx vite build` there: CI compares the committed bundle.

## Pinned dependencies

`installer/update-locks.sh` updates the locks. Then run `installer/audit-locks.sh` and
`python3 installer/check-tools-lock.py`, and record what changed in
[docs/security/deps.lock.md](security/deps.lock.md). A Critical or High with a fix blocks the merge.

Rules for contributors: [CLAUDE.md](../CLAUDE.md) and [guidelines.md](guidelines.md).
