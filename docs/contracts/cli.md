# CLI (`osint`) — implemented by ⑤ in `tools/osint_os/cli.py` (argparse, no extra deps)

```
osint detect <input>                       # show detected entity types
osint suggest <input> [--category C] [--limit N] [--json]
osint catalog stats | search <q> | show <id>
osint modules [--json]
osint case new <name> [--desc D] [--scope example.com,203.0.113.0/24]
osint case list | use <name> | show [<name>] | verify [<name>] | export [<name>] [-o F]
osint run <input> [--type T] [--country KR] [-m mod1,mod2] [--direct] [--active] [--case NAME] [--json]
osint pivot <entity-id> [-m ...] [--direct] [--active]
osint findings | entities [--type T] [--q TEXT] | show <entity-id> | note <entity-id> <text>
osint graph [--format json|dot]
osint report [--format html|md|json] [-o FILE]
osint approvals list | approve <id> | deny <id>   # approve/deny open a GUI confirmation dialog
osint tools list | install <name> | verify       # external tools from /etc/osint-os/tools.lock.json (⑨)
osint net status | tor on|off | lan allow|deny   # (③) needs sudo; prints firewall/Tor state
osint doctor                                     # self-test of hardening + runtime (③/⑬)
osint update [--check]                           # apt + catalog + vulnerability scan (⑨)
osint update --data [--check]                    # newest signed data pack (catalog, maigret DB), gpgv-verified (⑨)
osint data status | update sanctions [--json]    # sanctions lists (OFAC, UN, UK) on this computer; downloads only on this command, a list that fails keeps its older copy (exit 4) (⑤)
osint keys list [--json] | set NAME | rm NAME    # data-source API keys in the keyring; value from a hidden prompt or stdin, never argv or output (⑤)
osint ai setup claude|codex|grok|ollama          # (⑪) configure provider / install pinned CLI
osint studio                                     # start the GUI
```
* Current case is stored in `~/.config/osint-os/current-case`.
* `--json` emits one JSON object per line (RunEvent / item) for scripting.
* Exit codes: 0 ok, 1 usage, 2 not found, 3 policy denied, 4 partial failure.
* `--direct` raises level_max to `direct`; `--active` to `active` (requires case scope + the
  entity in scope + an interactive TTY confirmation).
* Root helpers (`net`, `tools install|verify`, `update`) run as `sudo -- /usr/lib/osint-os/<helper> …`
  on a terminal, so sudo may prompt for the password (only read-only / protection-raising
  `osint-net` forms are NOPASSWD); without a terminal `sudo -n` is used and a password-gated
  action fails instead of hanging.

A run stopped by a signal exits with 128 + the signal number.
