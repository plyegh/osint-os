# Module API

Code: `tools/osint_os/core/module.py` (authoritative). Modules live in
`tools/osint_os/modules/{infra,person,media}/` and are registered in
`tools/osint_os/modules/__init__.py::REGISTRY` (a `dict[str, type[Module]]`, built by
importing each category package's `MODULES` list).

## Rules for module authors (⑥ ⑦ ⑧)
1. **Levels** — `passive` (third-party sources only), `direct` (normal requests to the target,
   no scanning), `active` (scan/brute force). The runtime refuses to start a module whose level
   is above the run's `level_max`; `active` additionally needs the entity to be `in_scope`.
2. **Network only through `ctx.http` / `ctx.dns`.** Declare every third-party host in `hosts`.
   `direct` modules may also contact the target entity's own host. The client refuses private,
   loopback, link-local and multicast addresses (SSRF guard), re-checks policy on every
   redirect, caps body size, sets the OSINT OS User-Agent and enforces `rate_per_host`.
   Direct connections are pinned at connect time: the network backend resolves the name once,
   refuses unless **every** address is public and connects to the vetted IP before any request
   byte is sent (SNI/`Host` stay the name), so DNS rebinding cannot reach local services. Only
   the Tor proxy (net mode `tor`) skips local DNS/peer checks; any other proxy is opt-in
   (`net.proxy`, or `net.use_env_proxy = true`, default false) and keeps the static + DNS checks.
3. **Subprocesses only through `ctx.run_bin`** (no shell, bubblewrap sandbox). Binaries must be
   listed in `requires_bins`. Never let an untrusted value become an option (`--` separator, or
   reject values starting with `-`).
4. **Identity and card numbers** are masked (`core.detect.mask_sensitive`) in everything a module emits; only the raw evidence
   file keeps them. **No secrets in findings, logs or evidence.** Keys come from `ctx.secret(name)`. A module may read names in its
   `requires_secrets` (required: the module is skipped without them) or any shared data-source key in
   `osint_os.core.secrets_store.SOURCE_KEYS` (optional). AI provider keys (`llm.*`) are never readable by modules.
   New source keys must be added to `SOURCE_KEYS`. (Residual: modules can read every SOURCE_KEYS key, though they
   can only send it to their declared hosts; a per-module `optional_secrets` declaration is the planned tightening.)
   Runtime guarantees (v0.2.0): a module whose `requires_bins` are not installed, or whose `requires_secrets` are not
   in the keyring, is skipped (RunEvent `log` with `skipped: true, reason`; audit `module.skip`; not an error;
   `finished.data.skipped`). `ctx.http` retries 429/503 at most twice, honouring Retry-After (<= 30 s) within the
   module's timeout; otherwise it returns the response.
5. Yield findings as you go (streaming), keep each module < `timeout` seconds, raise
   `ModuleError` for expected failures (it is shown to the user, not a traceback).
6. **Excluded by policy (§6):** breach/leak-database lookups, face recognition, credential
   stuffing, anything that logs in with someone else's account.
7. Tests: every module ships `tests/` cases that run **offline** with a fake Context
   (`osint_os.core.testing.FakeContext`) and recorded fixtures.

## Runtime guarantees (⑤ implements)
* Each module run is wrapped: start/finish/error events, wall-clock timeout, exception
  isolation (one module failing never stops the run), audit log entry.
* Concurrency: global semaphore (default 8) + per-host token bucket, shared by all runs of one process
  (hosts in `core.ratelimit.SHARED_HOSTS`, now GDELT: also between processes, by a locked file in the runtime directory).
* Results are merged into the case store as they stream.
* Pivot = run modules whose `input_types` include the selected entity's type.

## Errors (0.4.0)
`ModuleError(message, code=...)` with code `error offline blocked rate_limited timeout needs_key not_installed bad_input`.
`ctx.dns.resolve` returns `[]` only for NXDOMAIN / no such record; when no answer can be had it raises
`ModuleError(code="offline")`. Never store "absent" for a lookup that failed, and never end `ok` when every lookup failed.
`resolves_target = True` marks modules that send DNS queries for the input name (AI calls of these need scope, analyst input
or an approval). `person.maigret` sets it too: a user name entered by the investigator is accepted.

## Notes and outcomes (0.5.0)
`LogEvent(level, message, code="", about=())`: `about` see "Watches"; `code` is a stable name the GUI can translate; use `info(msg, code)` / `warn(msg, code)`.
| Code | Meaning |
|---|---|
| `no_result`, `not_seen_baltic`, `not_heard_adsb` | asked, and the source knows nothing |
| `private_not_sent`, `text_too_long` | nothing was sent |
| `name_too_common` | too many entries match, none is shown |
| `list_missing`, `list_damaged`, `list_unsupported` | a local list was not checked: no copy, unusable copy, or it never carries such values |
| `list_outdated`, `partial`, `name_only` | checked with an old list; not everything is here; matched by the name only |
| `more_matches` | a search has more hits; the best ones are the answer. Only for a module with `history = True` |

The runtime adds `outcome` and `notes: [{level, message, code}]` (max 5 of 300 characters, warnings first choice) to
`module_finished` and `module_error`. `outcome`: `failed`; `found` (another entity or a relation, or the input with new
attributes and no code of the first three rows); `nothing`; `not_checked`. `Case.store.runs()` keeps them in `results`.
Modules that take an `ip` or `netblock` check it with `public_net()` and yield `not_sent()` for private or reserved ones.

## Watches (0.6.0)
Two class attributes tell a watch (`core/watch.py`) how to compare two answers of a module:
* `volatile_attrs: tuple[str, ...] = ()`: attributes that differ at every request or say nothing about the target (time of retrieval, position in a
  ranking), as dotted paths (`"rdap.status"`; lists are looked into). `("*",)` = every attribute, for modules that only build links.
  `evidence` and `text_evidence` are always left out.
* `history: bool = False`: `True` for an archive or a part of a longer list. What is missing from a later answer is not gone, so the module
  never produces `removed`. The best hits of a search are such a part (`person.wikidata`, `infra.gleif`): say that there are more with
  `info(msg, "more_matches")`, and new hits and changed attributes are still compared.
* `rotating: frozenset[str] = frozenset()`: entity types of which a source shows only some at a time. DNS gives a few addresses of a large
  pool in turns, so `infra.dns` has `{"ip"}`. Such an entity (and its relations) is `removed` only when it is missing in **two complete checks
  in a row**; a check that did not answer does not count. `finished` lists the first miss in `waiting`. When an address that was reported
  as gone has come back in three checks, or three checks in a row bring addresses never seen while others are away, the source is taken for a
  changing pool: from then on only an address in another network (another /16, or /32 with IPv6) is reported, and `not_checked` says
  `changing_pool`. Two empty answers in a row end that. What stays: about 4 checks with noise until the rule holds, longer for a pool that is
  spread over many networks.

**Cut lists.** Whoever keeps only a part of a list must say so, or a watch reports the entry that fell out as `removed`. Cut with
`as_list(value, cap)` or `first(items, cap)` of `_common.py`: they note it (`core/cuts.py`) and the runtime adds a `partial` note. With a plain
slice, yield `info(msg, "partial")` yourself or declare the attribute in `volatile_attrs`. `tests/modules/test_cut_lists.py` holds one answer
over the limit for every module that can be watched; a new module needs an entry there.

**Incomplete answers.** End with an error, or say that something is missing (`warn(msg, "partial")` or any other warning): the baseline is kept.
Name what is missing when you can, and the rest is still compared: `warn(msg, "partial", about)`, `first(items, cap, *about)`,
`as_list(value, cap, *about)`, `Lookups(name, rdtype, cap, about)`. `about` holds attributes as dotted paths (`"dns.caa"`) and kinds of relations
(`"name_server"`: these relations, and the entities that hang on nothing else). One part without a name makes the whole answer incomplete.
`infra.dns`, `infra.ptr`, `infra.asn`, `person.email_domain` and `person.wikidata` do this; of the others a part is still not compared at all. A warning that does not mean a hole must be in `_COMPLETE` of `core/watch.py`.
An answer without anything in it is believed only the second time in a row (`empty_answer`); a check that failed in between does not count.
So never add a fact of your own ("no DMARC") to an answer in which no source said anything. Tell "asked, nothing known" (`no_result`)
from "could not ask" (`ModuleError`) all the same.

## 1.1.0
* `web.page` (`core/webpage.py`) is the one module with `hosts = ("*",)`, any public host. It is not in `REGISTRY`: only the gateway starts it, for one
  address at a time (`open_page`, ai-gateway.md). A module of the registry must not use `"*"`.
* `person.page_links` (`direct`) and `person.github_site` (`passive`, `*.github.io`) do not follow a redirect to another host: the address is reported
  as a `url` entity and the note says that it was not visited. Modules that follow links between profiles set `certainty` (entities.md).
* A program that reserves far more memory than it uses can be started with `ToolLimits(data=...)` (`RLIMIT_DATA`) instead of `memory`.

## 1.2.0
* `account` whose value is an http(s) address: the host in it is the target, as with a `url` (rule 2, and the case scope). A `direct` module that takes
  `account` may contact this host, its subdomains and the port in the address. Accounts of chat exports are names and have no host.
  Affected now: `person.mastodon` only. A new `direct` module with `account` in `input_types` must check the address itself: most accounts are at
  a platform, not on a server of their owner.
* `person.mastodon` (`direct`, `account` and `url`): asks only the server in the address, never the server a copy came from.
* Codes of notes: `posts_opted_out` (the owner does not want to be found or indexed: profile only), `posts_not_read` (account suspended),
  `copy_of_account` (this server has only a copy, posts can be missing), `shared_certificate` (1.5.0: a certificate also names other sites),
  `business_invalid`, `business_not_asked` (1.5.0: Korean business registration numbers).
* A list that shows an account at one time belongs into `_AS_READ` of `core/store.py`, or a merge keeps old entries beside new ones (entities.md).
