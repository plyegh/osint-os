# Image layout (paths inside the OS) — shared by ② ③ ⑤ ⑨ ⑪ ⑫ ⑬ ⑭

| Path | What | Owner |
|---|---|---|
| `/opt/osint-os/venv/` | app virtualenv (Kali python3, hash-locked wheels, `osint_os` installed) | ⑨ |
| `/opt/osint-os/tools/<name>/` | external Python tools, one venv each, hash-locked | ⑨ |
| `/usr/local/bin/osint`, `osint-mcp` | thin wrappers into the venv | ⑨ |
| `/usr/local/bin/osint-studio` | GUI shell (system python3 + gi) | ⑫ |
| `/usr/share/osint-os/catalog/catalog.json` | parsed cipher387 catalog (GPL-3.0, attribution) | ④ |
| `/usr/share/osint-os/branding/` | logo, wallpapers, icons | ⑭ |
| `/usr/share/osint-os/LICENSES/` | third-party licences, SBOM | ⑨ |
| `/etc/osint-os/osint.toml` | system config (UA, rate limits, concurrency) | ⑤ |
| `/etc/osint-os/policy.toml` | AI gateway policy (defaults safest) | ⑪ |
| `/etc/osint-os/tools.lock.json` | external tool pins + hashes | ⑨ |
| `/usr/lib/osint-os/selftest/` | boot/runtime self-tests (`osint doctor`) | ③ ⑬ |
| `/etc/nftables.conf`, `/etc/sysctl.d/90-osint-hardening.conf`, `/etc/modprobe.d/osint-blacklist.conf` | hardening | ③ |
| `/etc/firefox-esr/policies/policies.json` (Debian reads this first; `/usr/lib/firefox-esr/distribution/policies.json` links to it) | browser hardening policy | ③ |
| `/etc/skel/.claude.json`, `/etc/skel/.codex/config.toml` | MCP pre-config | ⑪ |
| `/etc/xdg/autostart/osint-studio.desktop`, `osint-firstboot.desktop` | session autostart | ③ ⑫ |
| `~/cases/` | investigations (0700) | ⑤ |
| `~/.config/osint-os/` | user config, current case | ⑤ |

Live user: `osint` (uid 1000), hostname `osint`. Build-time payload is staged at
`/opt/osint-os-payload/` and removed by the install hook.
