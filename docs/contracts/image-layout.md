# Image layout (paths inside the OS) — shared by ② ③ ⑤ ⑨ ⑪ ⑫ ⑬ ⑭

| Path | What | Owner |
|---|---|---|
| `/opt/osint-os/venv/` | app virtualenv (Kali python3, hash-locked wheels, `osint_os` installed) | ⑨ |
| `/opt/osint-os/tools/<name>/` | external Python tools, one venv each, hash-locked | ⑨ |
| `/usr/local/bin/osint`, `osint-mcp` | thin wrappers into the venv | ⑨ |
| `/usr/bin/osint` | starts `/usr/local/bin/osint`, for a `PATH` without `/usr/local/bin` (sudo, root terminal) | ③ |
| `/usr/local/bin/osint-studio` | GUI shell (system python3 + gi) | ⑫ |
| `/usr/local/bin/{atril,engrampa,mousepad,ristretto}` | start the program of that name through `open-file` (it starts from an empty home and shows only the opened file, or its case as `/case/<name>`; HARDENING #60) | ③ |
| `/usr/local/share/applications` | our order of default openers; hides openers we do not confine | ③ |
| `/usr/share/osint-os/catalog/catalog.json` | parsed cipher387 catalog (GPL-3.0, attribution) | ④ |
| `/usr/share/osint-os/branding/` | logo, wallpapers, icons | ⑭ |
| `/usr/share/osint-os/docs/{GUIDE,INSTALL}.{ko,en}.html` | guides for reading offline, made from `docs/*.md` | ⑨ |
| `/usr/lib/osint-os/lang.sh` | Korean or English texts for the system's own windows | ③ |
| `/usr/share/osint-os/LICENSES/` | third-party licences, SBOM | ⑨ |
| `/etc/osint-os/osint.toml` | system config (UA, rate limits, concurrency) | ⑤ |
| `/etc/osint-os/policy.toml` | AI gateway policy (defaults safest) | ⑪ |
| `/etc/osint-os/tools.lock.json` | external tool pins + hashes | ⑨ |
| `/usr/lib/osint-os/selftest/` | boot/runtime self-tests (`osint doctor`) | ③ ⑬ |
| `/etc/nftables.conf`, `/etc/sysctl.d/90-osint-hardening.conf`, `/etc/modprobe.d/osint-blacklist.conf` | hardening | ③ |
| `/etc/firefox-esr/policies/policies.json` (Debian reads this first; `/usr/lib/firefox-esr/distribution/policies.json` links to it) | browser hardening policy | ③ |
| `/usr/lib/osint-os/ai/{launch,install-cli,templates/}` | start Claude Code / Codex as `osint-ai`, download the pinned program, their MCP configuration (copied to `/var/lib/osint-ai`; none in `/etc/skel`) | ⑪ |
| `/usr/share/osint-os/ai-clis/<name>/` | lockfiles of the two programs: address, version, sha512 | ⑨ |
| `/opt/osint-os/ai-clis/<name>/` | the program itself; not in the image, made by `install-cli` at the first start | ⑪ |
| `/usr/lib/osint-os/osint-clipboard` | `on\|off\|status [--json]`: clipboard shared with the host (SPICE). Root for on and off; `on` asks for the password | ③ |
| `/usr/lib/osint-os/{clipboard-share,clipboard-lib.sh}` | its window (menu "Clipboard sharing") and the program of the session | ③ |
| `/etc/systemd/system/osint-clipboard.service` | the daemon; disabled as shipped, enabled = the user's choice. The package's own units and autostarts are removed and masked | ③ |
| `/etc/xdg/autostart/osint-studio.desktop`, `osint-firstboot.desktop` | session autostart | ③ ⑫ |
| `/etc/xdg/autostart/osint-folders.desktop`, `/usr/lib/osint-os/folder-bookmarks` | standard folders in the file manager without the question about renaming (1.1.0) | ③ |
| `~/cases/` | investigations (0700) | ⑤ |
| `~/.config/osint-os/` | user config, current case | ⑤ |

Live user: `osint` (uid 1000), hostname `osint`. Build-time payload is staged at
`/opt/osint-os-payload/` and removed by the install hook.

## Data packs (v0.2.0)
- `/usr/share/osint-os/keys/datapack.gpg` (root 0644, binary `gpg --export`): data-pack signing key; absent = `osint-update --data` refuses.
- `/var/lib/osint-os/kept-packages` (root, 0644; only on updated systems): `NAME: REASON`, packages an update left in place on purpose. The self-test reads it.
- `/var/lib/osint-os/datapack/current -> packs/<version>/` with `manifest.json`, `catalog/catalog.json`, `maigret/data.json`.
  The catalog loader and `person.maigret` (`--db`) prefer these files; the sandbox binds the directory read-only.
- `/usr/lib/osint-os/open-url`: the only program OSINT Studio may start outside its AppArmor profile (http(s) -> firefox-esr).
