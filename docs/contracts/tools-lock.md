# External tools lock — owner ⑨, audited by ⑩ (`installer/tools.lock.json`)

Every third-party tool that is not a Kali package is pinned here. Installed into
`/opt/osint-os/tools/<name>/` (Python: venv + `pip install --require-hashes --no-deps`;
Go/other: release asset verified by SHA-256). Kali packages are trusted via the archive
signature and are listed only in `os/kali-config/variant-osint/package-lists/`.

```json
{
  "schema": 1,
  "tools": [
    {
      "name": "maigret",
      "kind": "python",                       // python | binary
      "version": "0.5.0",
      "source": "pypi",                       // pypi | github-release
      "requirements": "installer/locks/maigret.txt",   // uv pip compile --generate-hashes output
      "entrypoints": ["maigret"],
      "preinstalled": true,                   // baked into the ISO vs. `osint tools install`
      "license": "MIT",
      "catalog_id": "maigret",
      "reviewed": {"by": "⑩", "date": "2026-12-09", "osv": "clean", "notes": "…"}
    }
  ]
}
```
Rules: no `latest`, no unpinned VCS refs, no `curl | sh`. A tool with an open Critical/High
advisory that has a fix is not shippable (docs/guidelines.md §7.5).
