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
* Concurrency: global semaphore (default 8) + per-host token bucket.
* Results are merged into the case store as they stream.
* Pivot = run modules whose `input_types` include the selected entity's type.

## Errors (0.4.0)
`ModuleError(message, code=...)` with code `error offline blocked rate_limited timeout needs_key not_installed bad_input`.
`ctx.dns.resolve` returns `[]` only for NXDOMAIN / no such record; when no answer can be had it raises
`ModuleError(code="offline")`. Never store "absent" for a lookup that failed, and never end `ok` when every lookup failed.
`resolves_target = True` marks modules that send DNS queries for the input name (AI calls of these need scope, analyst input
or an approval). `person.maigret` sets it too: a user name entered by the investigator is accepted.
