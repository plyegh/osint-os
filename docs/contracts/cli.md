# CLI (`osint`) — implemented by ⑤ in `tools/osint_os/cli.py` (argparse, no extra deps)

```
osint detect <input>                       # show detected entity types
osint suggest <input> [--category C] [--limit N] [--json]
osint catalog stats | search <q> | show <id>
osint modules [--json]
osint case new <name> [--desc D] [--scope example.com,203.0.113.0/24]
osint case list | use <name> | show [<name>] | verify [<name>]
osint case export [<name>] [--format archive|csv|graphml|stix|geojson] [-o F]
osint case import FILE [--name N] [--json]
osint run <input> [--type T] [--country KR] [-m mod1,mod2] [--direct] [--active] [--case NAME] [--json]
osint pivot <entity-id> [-m ...] [--direct] [--active]
osint findings | entities [--type T] [--q TEXT] | show <entity-id> | note <entity-id> <text>
osint watch add <entity-id> [-m mod1,mod2] [--every manual|daily|weekly] | list | rm <n> [--case NAME] [--json]
osint watch run [<n>] | run --due [--all-cases] | changes [<n>] [--since 7d|12h|2026-12-24] [--limit N]
osint watch auto on|off|status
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

## Export and import (0.6.0, E3 and E4)
* `archive` (default) is the whole case as `.tar.zst`, for a backup or another computer. The others hold the data only:
  `csv` (zip of `entities.csv` and `relations.csv`), `graphml`, `stix` (2.1), `geojson` (places). Without `-o` the file goes to
  `<case>/exports/`; the path is printed on stdout. Mode 0600, an existing file is never overwritten.
* An archive is tried at once: it goes the way of an import, and nothing is kept. When it would be refused (damaged evidence, broken
  audit log, over the import limits), stderr says `WARNING: this archive CANNOT be imported again` with the reason and its code, and
  the exit code is 4; the file stays. The same exit code with `could not be checked` means that this computer could not find out.
* `case import` reads only such an archive and makes a new case. Not taken over: the permission for outside AI services, approvals,
  scope, reports, the analyst mark, local paths, the schedule of watches. A refused archive leaves nothing behind.

## Watches (0.6.0, E1 and E2)
* `add`: an entity of the case and the modules to repeat (default: the passive ones that gave something in its last run). Always
  `passive`: a module above that is refused (exit 3). Adding the same entity with the same modules again only sets `--every`.
* `run`: the first run is the baseline. `NOT CHECKED: <module>: <reason>` lines name what could not be compared (exit 4). A module
  that gave something before and now gives nothing at all is listed there once (`empty_answer`); only a second empty answer in a row counts as
  `removed`.
* `changes` lists `added`, `removed`, `changed`, newest first. In text form it marks them as seen, with `--json` it does not.
* `auto on` turns on the daily user timer through `/usr/lib/osint-os/watch-timer`; exit 2 where there is none. The timer runs
  `osint watch run --due --all-cases`, which looks at watches with `--every daily|weekly` only.

A run stopped by a signal exits with 128 + the signal number.
