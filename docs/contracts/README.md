# Contracts (owner: ① architect)

Binding interfaces between roles. Only ① changes these files; any other role that needs a
change opens an issue/PR comment and waits. Code-level contracts live next to the code and are
equally binding:

| Contract | Where |
|---|---|
| Entity / relation / evidence model | [`entities.md`](entities.md), `tools/osint_os/core/entities.py` |
| Module API + Context + RunEvent | [`module-api.md`](module-api.md), `tools/osint_os/core/module.py` |
| Python API used by CLI, GUI, MCP | [`api.md`](api.md) |
| CLI | [`cli.md`](cli.md) |
| AI gateway / MCP | [`ai-gateway.md`](ai-gateway.md) |
| Studio (GUI) HTTP API | [`studio-api.md`](studio-api.md) |
| Image layout (paths inside the OS) | [`image-layout.md`](image-layout.md) |
| Catalog format | [`catalog.md`](catalog.md) |
| External tools lock | [`tools-lock.md`](tools-lock.md) |
| Design tokens | [`../design/tokens.json`](../design/tokens.json) (owner ⑭, consumed by ⑫ and ③) |

Python ≥ 3.12 (image ships Kali's python3, currently 3.14). Package name `osint_os`,
distribution `osint-os`, source root `tools/`.

Allowed runtime dependencies (anything else needs ① + ⑩ approval and an entry in
`docs/security/deps.lock.md`): `httpx`, `socksio` (Tor mode), `dnspython`, `networkx`,
`fastapi`, `starlette`, `pydantic`, `uvicorn`, `jinja2`, `mcp`. GUI shell uses Debian-packaged
`python3-gi` + WebKitGTK only.
