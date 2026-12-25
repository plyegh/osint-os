# Catalog format — owner ④ (`tools/osint_os/catalog/`, data in `data/catalog/`)

Source: cipher387/osint_stuff_tool_collection `README.md` (GPL-3.0). The parser records the
upstream commit SHA it parsed. Output `data/catalog/catalog.json`:

```json
{
  "source": {"repo": "cipher387/osint_stuff_tool_collection", "commit": "<sha>", "license": "GPL-3.0",
             "parsed_at": "<iso8601>"},
  "items": [
    {
      "id": "slug-of-name",                 // stable, unique
      "name": "Maigret",
      "url": "https://github.com/soxoj/maigret",
      "description": "…",                   // verbatim from upstream (untrusted text)
      "category": "Nicknames",              // top-level section
      "subcategory": "…",                   // nearest heading
      "input_types": ["username"],          // entity types (entities.md) inferred by rules
      "kind": "web" | "github" | "extension" | "bot" | "other",
      "github": {"repo": "owner/name", "stars": 123, "pushed_at": "…", "archived": false,
                 "license": "MIT", "language": "Python"} | null,
      "flags": ["dead", "paid", "registration", "leak-db", "face-recognition", "hidden-gem"],
      "integration": null | {"module": "person.maigret"} | {"tool": "<tools.lock name>"}
    }
  ]
}
```
* `flags` containing `leak-db` or `face-recognition` → never suggested (policy §6), kept only
  for completeness with the flag visible.
* `RESTRICTED_IDS` in `catalog/__init__.py`: items that fall under the same policy although their text does not say so (leaked data,
  other people's bot tokens, password guessing, account probing). Look for new ones whenever the catalog is updated.
* "free" and "no sign-up" only mean that upstream does not mark the item otherwise; the page must say so.
* `suggest` ranking: input-type match, not dead, integrated first, hidden gems boosted,
  then GitHub activity.

## Python API (`osint_os.catalog`) — used by `osint_os.api.suggest`
```python
load(path: str | Path | None = None) -> dict      # default: /usr/share/osint-os/catalog/catalog.json,
                                                  # falling back to <repo>/data/catalog/catalog.json
search(q: str, *, limit: int = 20) -> list[dict]
browse(q="", group=None, free=False, no_signup=False, kind=None, types=None, offset=0, limit=60)
    -> {"total", "items", "groups": {id: count}}  # tools page: task groups (groups.py), never restricted or dead items
suggest_for_types(types: list[str], *, limit: int = 15, category: str | None = None) -> list[dict]
stats() -> dict                                   # counts per category / kind / flag
```
