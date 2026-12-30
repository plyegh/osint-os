# CLI (`osint`) — implemented by ⑤ in `tools/osint_os/cli.py` (argparse, no extra deps)

```
osint detect <input>                       # show detected entity types; for coordinates also the nearest town (offline)
osint suggest <input> [--category C] [--limit N] [--json]
osint catalog stats | search <q> | show <id>
osint modules [--json]
osint case new <name> [--desc D] [--scope example.com,203.0.113.0/24]
osint case list | use <name> | show [<name>] | verify [<name>]
osint case export [<name>] [--format archive|csv|graphml|stix|geojson] [-o F]
osint case import FILE [--name N] [--json]     # without --name: the name in the archive, or the next free one (name-2)
osint run <input> [--type T] [--country KR] [-m mod1,mod2] [--direct] [--active] [--case NAME] [--json]
osint pivot <entity-id> [-m ...] [--direct] [--active]
osint findings | entities [--type T] [--q TEXT] | show <entity-id> | note <entity-id> <text>
osint watch add <entity-id> [-m mod1,mod2] [--every manual|daily|weekly] | list | rm <n> [--case NAME] [--json]
osint watch run [<n>] [-v] | run --due [--all-cases] | changes [<n>] [--since 7d|12h|2026-12-24] [--limit N]
osint watch auto on|off|status
osint graph [--format json|dot]
osint report [--format html|md|json] [--lang en|ko] [-o FILE] [--tz ZONE] [--title T] [--author A] [--summary TEXT | --summary-file FILE]
             [--section summary,findings,unchecked,notes,changes,evidence,method] [--appendix values,log|none]
             [--mask phones,emails,names|none]
osint approvals list | approve <id> | deny <id>   # approve/deny open a GUI confirmation dialog
osint tools list | install <name> | verify       # external tools from /etc/osint-os/tools.lock.json (⑨)
osint net status | tor on|off|strict | lan allow|deny   # (③) needs sudo; prints firewall/Tor state
osint doctor                                     # self-test of hardening + runtime (③/⑬)
osint update [--check]                           # apt + catalog + vulnerability scan (⑨)
osint update --data [--check]                    # newest signed data pack (catalog, maigret DB), gpgv-verified (⑨)
osint data status | update sanctions [--json]    # sanctions lists (OFAC, UN, UK) on this computer; downloads only on this command, a list that fails keeps its older copy (exit 4) (⑤)
osint keys list [--json] | set NAME | rm NAME    # data-source API keys in the keyring; value from a hidden prompt or stdin, never argv or output (⑤)
osint ai setup claude|codex|grok|ollama          # (⑪) configure provider / install pinned CLI
osint ai claude|codex [--case NAME]              # (⑪) start it as osint-ai; the first start installs it (asks for the password). Not with "Tor only"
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
  `csv` (zip of `entities.csv`, `relations.csv` and `changes.csv`), `graphml`, `stix` (2.1), `geojson` (places). `-o` is a file or an
  existing folder; `-o out.csv` becomes `out.csv.zip`, and stderr says so. Without `-o` the file goes to `<case>/exports/`; the path is
  printed on stdout. Mode 0600, an existing file is never overwritten. Paths of this computer are left out at every level.
* `entities.csv`: `latitude` and `longitude` as numbers, the 30 most common simple attributes as `fact: <name>` columns, all of them as JSON
  in `attributes`. `gone_since` and `gone_according_to` (csv, graphml) say since which check a watch no longer sees it.
* An archive is tried at once: it goes the way of an import, and nothing is kept. When it would be refused (damaged evidence, broken
  audit log, over the import limits), stderr says `WARNING: this archive CANNOT be imported again` with the reason and its code, and
  the exit code is 4; the file stays. The same exit code with `could not be checked` means that this computer could not find out.
* `case import` reads only such an archive and makes a new case. Not taken over: the permission for outside AI services, approvals,
  scope, reports, the analyst mark, local paths, the schedule of watches. A refused archive leaves nothing behind. A `--name` that is taken
  is refused (exit 1), after the archive itself was checked; nothing is ever overwritten.
* Notes that came with an archive have the author `imported:<author>` and are shown as the sender's. Evidence that is listed but has no
  file in the archive is counted (`missing_evidence`).
* Limits of an import, against archives that fill the memory: database 144 MB, 500,000 rows per table, 100,000 elements in one JSON value,
  6 million in the whole case (a row counts as 8). A case with 50,000 entities needs about 100 MB and 4 million. Refused with `too_large`. An export warns by the same limits.

## Watches (0.6.0, E1 and E2)
* `add`: an entity of the case and the modules to repeat (default: the passive ones that gave something in any run and whose answer can
  change). Always
  `passive`: a module above that is refused (exit 3). Adding the same entity with the same modules again only sets `--every`.
* `run`: the first run is the baseline. `NOT CHECKED: <module>: <reason>` lines name what could not be compared (exit 4). A module
  that gave something before and now gives nothing at all is listed there once (`empty_answer`); only a second empty answer in a row counts as
  `removed`; a check that failed in between does not count. When only a part is unknown, the line says so and the rest is compared. Addresses that DNS shows in turns count as `removed` when they are missing in two checks in a row; the first time they are listed
  after `not shown this time`. Text output shows what is new only; `-v` shows everything the sources said. `run --due` says
  `nothing is due` on stderr.
* `changes` lists `added`, `removed`, `changed`, newest first, with the relation to the watched entity in brackets (`name_server`,
  `registered_by, registrar`). Before the first check stderr says `not checked yet`; a number that never existed gives exit 2. In text form it marks them as seen, with `--json` it does not.
* `auto on` turns on the daily user timer through `/usr/lib/osint-os/watch-timer`; exit 2 where there is none. The timer runs
  `osint watch run --due --all-cases`, which looks at watches with `--every daily|weekly` only, in all cases, and uses the network
  mode that is active then.
* Kept: 2,000 changes per check and 10,000 per watch (`removed` stays longest), 50,000 known entries per watch and module. What was left
  out is said as `NOT CHECKED` and in the audit log.
* `show`, `entities`, the report and the exports mark what is gone: `no longer shown by <module> since the check of <date>`. The mark
  goes away when any source shows it again.

## Report (0.7.0, G3)
* `--section`, `--appendix`, `--mask` take a comma separated list and may be repeated; `none` empties the list. What is not given comes from
  the draft saved in Studio, `--mask` included; what is given holds for this one file and is not saved. `--summary-file -` reads stdin (UTF-8).
  An unknown name gives exit 1.
* The order is fixed. The parts are numbered as they appear. JSON holds everything whatever `--section` and `--appendix` say; `--mask` counts there, too.
* With `--mask` stderr says what was hidden and that pictures and evidence files are not changed. The file is then called
  `report-<time>` instead of after the case.

A run stopped by a signal exits with 128 + the signal number.

## Remove (0.9.0, A3)
```
osint item remove ID [--yes]       # an item with its relations, notes and the evidence no other item uses
osint case delete NAME [--yes]     # the whole case folder and its watches
```
Both ask first unless `--yes` is given, and exit with an error while a run goes on.

## 1.0.0
* `case verify` prints a third line, `database:`; exit 4 when any of the three fails.
* `case list` marks a case that cannot be opened now as unavailable, not as damaged, and shows all others.
* `entities` and `watch changes` say on stderr when `--limit` cut the list.
* `run NAME.ext` with a file ending and no such file: refused (`missing_file`), nothing is sent. `--type` overrides.
* `report --tz ZONE` (IANA name, default UTC); the zone is named in the report.
* `catalog search` without a hit says so, exit 2.

## 1.1.0
* `/usr/bin/osint` starts the command where `PATH` has no `/usr/local/bin` (`sudo`, root terminal). With `sudo`, commands that work
  on cases say on stderr that they use the cases of root.
