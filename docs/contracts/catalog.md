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
* `catalog/policy.py`: `RESTRICTED` (id -> why) for items that fall under the same policy although their text does not say so (leaked data,
  account look-up by phone or mail address, data brokers, other people's keys and passwords, following a person, search by face), and
  `DEAD` (id -> how we know). Look for new ones whenever the catalog is updated.
* "free" and "no sign-up" only mean that upstream does not mark the item otherwise; the page must say so.
* `suggest` ranking: input-type match, not dead, integrated first, hidden gems boosted,
  then GitHub activity.
* `api.suggest` with a text that could only be a name or a keyword: words that `browse` understands (1.5.0) get its list, a sentence that it does not
  understand (more than three words, or three in small letters) only items with all of its words, often none. Everything else goes by type.

## Python API (`osint_os.catalog`) — used by `osint_os.api.suggest`
```python
load(path: str | Path | None = None) -> dict      # default: /usr/share/osint-os/catalog/catalog.json,
                                                  # falling back to <repo>/data/catalog/catalog.json
search(q: str, *, limit: int = 20) -> list[dict]
browse(q="", group=None, free=False, no_signup=False, kind=None, types=None, offset=0, limit=60)
    -> {"total", "items", "groups": {id: count}, "types", "ignored", "none"}
                                                  # tools page: task groups (groups.py), never restricted or dead items
suggest_for_types(types: list[str], *, limit: int = 15, category: str | None = None) -> list[dict]
stats() -> dict                                   # counts per category / kind / flag
```

### How `browse` reads a question (the same for the built-in tools)
* `types`: entity types the words of `q` are about, best first (`배 위치` -> `["vessel"]`, `사람 찾기` -> `["person", "username"]`,
  `회사 확인` -> `["organization"]`); `[]` when the words name none. **The page shows a built-in tool when its own text matches `q`, as
  before, or when one of its `input_types` is in this list.** It is what the question means, not the filter `types`.
* Words that say nothing about the tool (찾기, 조회, 확인, ...) and Korean particles (사진**을**) are dropped.
* `ignored`: words that are not understood, left out because another word is. With no word understood, `q` is searched as typed.
* When no item has all the words, the items with the most of them are returned.
* `none`: why the list is empty on purpose, else `null`: `"policy"` (face search, leaked data, passwords, locating a phone, sites an address is signed up to: not done here)
  or `"no_tool"` (the source list has nothing for it: 택배, 등기부등본). `types` is `[]` in both cases.
* Restricted and dead hold per URL: when one entry of an address is restricted or dead, every entry of that address is.
