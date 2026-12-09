# NOTICE — catalog data

`catalog.json` is derived from the README of
[cipher387/osint_stuff_tool_collection](https://github.com/cipher387/osint_stuff_tool_collection)
("Cyber Detective's OSINT tools collection", © cipher387 / Cyber Detective and contributors),
licensed under the **GNU General Public License v3.0**.

* Parsed upstream commit: `bc0d81924d678b4fb5347e5fed86947098d866e1` (2026-12-07);
  README SHA-256 `52a519a67e738cd93eee1526591af19761c5cda32d9df274a1c557ba0fe064ae`
  (verified against `raw.githubusercontent.com/.../<commit>/README.md`).
* Item names, URLs, descriptions and section titles are taken from that README and are
  redistributed under GPL-3.0. Our additions (ids, input types, flags, GitHub/Kali/PyPI
  metadata, integrations, hidden-gem notes) are part of OSINT OS, GPL-3.0-or-later.
* The complete corresponding source of this derived data is the upstream README at the commit
  above plus `tools/osint_os/catalog/` (rebuild: `python3 -m osint_os.catalog build --readme
  README.md --commit <sha>`).
* A copy of the GPL-3.0 text is available at https://www.gnu.org/licenses/gpl-3.0.txt and ships
  in the OS image at `/usr/share/common-licenses/GPL-3`.

GitHub metadata (`github-cache.json`) comes from the GitHub search API; Kali package versions from
the kali-rolling `Packages` index; PyPI data from the PyPI JSON API.

Descriptions are **untrusted third-party text**: render escaped, never execute, wrap before
passing to an LLM. Listing a service does not mean OSINT OS endorses or integrates it; items
flagged `leak-db`, `face-recognition` or `credentials` are kept for completeness only and are
never suggested (guidelines §6).
