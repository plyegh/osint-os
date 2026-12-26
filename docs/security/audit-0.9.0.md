# Security audit for 0.9.0 (2026-12-26)

Two reviews by people who had not written the code: the whole product of 0.8.0 before the work, and the change `bccba41..` after it.
No Critical or High finding in either. Every finding below was reproduced before it was fixed, and has a test.

| Finding | Severity | State |
|---|---|---|
| Masked report kept the SHA-256 that Gravatar uses of a hidden e-mail address, so a guess could be confirmed | Medium | fixed: hashes our checks make of masked values are hidden, file hashes stay (`core/redact.py`) |
| A collected text that ends in a person's name and `…` made every masked report of the case fail | Medium | fixed |
| A case deleted while its export was written came back as an invisible folder with data | Medium | fixed: the folder of a case is never made again by a writer (`core/fsutil.py`, `within`) |
| Words written right behind a link in a chat went into the link item | Medium | fixed before release: a link ends at the first character that is not ASCII (`modules/media/_chat.py`) |
| A value cut at its beginning or in the middle of a text (`…-1234-5678`) escaped masking | Low | fixed for cuts at every `…`; parts under 4 characters (2 in Hangul) stay |
| An imported archive could break the reports of its own case | Low | fixed: refused as damaged |
| Any local user could hold the locks of `osint-net`, `lan-prefixes` and the updater, and so block them | Low | fixed: the files are only open to root |
| A link target could hold control characters nobody sees | Low | fixed: then it is no target |
| `osint-net-boot`, `osint-net-resume` ran with all rights of root | hardening | sandboxed, HARDENING #69 |
| Ghostscript (177 CVEs in Debian's tracker, one in KEV) came with the PDF viewer | hardening | removed, HARDENING #70 |
| theHarvester's `duckduckgo` source opened addresses of the answer, possibly the target's, in a passive check | Medium | removed, with two sources that cannot work without a key |

**Accepted**
- Update bundles are not signed yet: the owner must create the key. The SHA-256 on the release page is the only proof.
- Next to `…` a date or a product number that looks like a phone number is hidden too. Hiding too much is the safe side.
- In a chat export a line like `word: text` counts as a message of "word". The file cannot say otherwise.
- Removing is no secure erase, and the audit log keeps the type and value of a removed item. Both are said on the screen before it.
- systemd leaves out a sandbox setting when the kernel lacks the feature. The shipped kernel has them all; the self-test checks the effect.
