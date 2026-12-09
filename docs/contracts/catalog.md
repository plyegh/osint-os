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
* `suggest` ranking: input-type match, not dead, integrated first, hidden gems boosted,
  then GitHub activity.
