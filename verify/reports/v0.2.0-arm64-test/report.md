# v0.2.0 arm64 test ISO

sha256 `b234a4d552a3d83a92fb22bbf83d64d605e8652bad6f4f099570aa817c46eeb6`, built by CI from commit 4493854. QEMU TCG
(`virt`, UEFI, virtio-gpu, USB CD); **not run on a Mac / UTM yet**.

| Check | Result |
|---|---|
| Release gate | BLOCK 0 |
| Static ISO check | PASS |
| Live boot self-test | PASS 211/211 |
| Easy install onto an encrypted disk | FINISHED |
| Installed system self-test | PASS 209/209, CLI demo completed |

Screenshots: `live-desktop.png` is this ISO. `installer-password.png` and `passphrase-prompt.png` were taken with the
previous arm64 build's installer / installed disk, started directly with this ISO's console parameters.
Open: one AppArmor `bind` denial for `osint-net` per boot (also seen on amd64).
