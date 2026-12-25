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
Optional for `python`: `overrides` (package names whose upper version cap is deliberately exceeded for a security fix) and `omitted`
(packages the tool asks for that nothing we run imports; left out of the lock with uv `--excludes`, list in
`installer/requirements/<name>.excludes.txt`). `install-tool` accepts exactly these gaps in `pip check`, nothing else.

Rules: no `latest`, no unpinned VCS refs, no `curl | sh`. A tool with an open Critical/High
advisory that has a fix is not shippable (docs/guidelines.md §7.5).

## `binary` kind (v0.2.0)
Fields: `url` (https only; no credentials, query, spaces or `..`), `sha256`, `size` (int, <= 1 GiB),
`archive` (`tar.gz|tar.xz|tar|zip|raw`), optional `bin_dir` (relative, no `..`), `source: github-release`.
`package` (optional, Python tools): name of the library when the program itself is ours (`osint-codes`, `osint-c2pa`).
install-tool downloads with curl (`--proto =https --tlsv1.2 --max-filesize size`), checks size + SHA-256 before
opening the file, extracts with traversal/symlink/hardlink/device refusal, normalises modes (no set-uid),
installs root:root and restores the previous version on any failure. `--offline DIR` takes `DIR/<basename url>`.
