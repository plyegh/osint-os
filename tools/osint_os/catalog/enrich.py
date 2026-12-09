"""Build-time enrichment of the catalog: GitHub metadata, Kali packaging, PyPI presence.

Runs on a developer/CI machine, never inside the live OS. Network access:

* GitHub **search** API through the ``gh`` CLI (per-repo endpoints may be unavailable), batched as
  ``repo:a/b repo:c/d …`` queries (q ≤ 256 chars), paced for the 30 req/min search limit and
  cached in ``data/catalog/github-cache.json`` so reruns do not re-query;
* PyPI JSON API (``https://pypi.org/pypi/<name>/json``), only for Python repos, cached too.

Kali packaging is detected offline from a ``Packages`` index (``Homepage:`` → GitHub repo).
Responses are untrusted: only whitelisted scalar fields are kept, strings are capped.
Commands are run with an argument list (never a shell).

CLI::

    python3 -m osint_os.catalog.enrich data/catalog/catalog.json \
        --cache data/catalog/github-cache.json --kali-packages /tmp/kali-Packages [--pypi] [--offline]
"""
from __future__ import annotations

import argparse
import datetime as _dt
import difflib
import json
import re
import shutil
import subprocess  # nosec B404
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from pathlib import Path

from .parser import clean_text, github_repo

QUERY_MAX = 256
SEARCH_PAUSE_S = 2.5
PYPI_PAUSE_S = 0.25
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
CACHE_VERSION = 1
USER_AGENT = "osint-os-catalog-builder/0.1"

SearchFn = Callable[[str], dict]
PypiFn = Callable[[str], dict | None]


# --------------------------------------------------------------------------- cache
def load_cache(path: Path) -> dict:
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("version") == CACHE_VERSION:
            data.setdefault("repos", {})
            data.setdefault("missing", {})
            data.setdefault("pypi", {})
            return data
    return {"version": CACHE_VERSION, "repos": {}, "missing": {}, "pypi": {}}


def save_cache(path: Path, cache: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cache, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def _now() -> str:
    return _dt.datetime.now(_dt.UTC).replace(microsecond=0).isoformat()


# --------------------------------------------------------------------------- GitHub search
def gh_search(query: str) -> dict:
    """Run one search query through ``gh`` (argv list, no shell)."""
    gh = shutil.which("gh")
    if not gh:
        raise RuntimeError("gh CLI not found")
    # fixed argv; the query is built only from repo names validated by parser.github_repo()
    proc = subprocess.run(  # nosec B603
        [gh, "api", "-X", "GET", "search/repositories", "-f", f"q={query}", "-f", "per_page=100"],
        capture_output=True, timeout=60, check=False,
    )
    if len(proc.stdout) > MAX_RESPONSE_BYTES:
        raise RuntimeError("response too large")
    if proc.returncode != 0:
        msg = (proc.stdout + proc.stderr).decode("utf-8", "replace")[:500]
        raise SearchError(msg, status=422 if "422" in msg or "Validation Failed" in msg else 0)
    return json.loads(proc.stdout)


class SearchError(RuntimeError):
    def __init__(self, msg: str, status: int = 0):
        super().__init__(msg)
        self.status = status


def batch_queries(repos: Iterable[str], limit: int = QUERY_MAX) -> list[list[str]]:
    batches: list[list[str]] = []
    cur: list[str] = []
    length = 0
    for repo in repos:
        term = f"repo:{repo}"
        add = len(term) + (1 if cur else 0)
        if cur and length + add > limit:
            batches.append(cur)
            cur, length = [], 0
            add = len(term)
        cur.append(repo)
        length += add
    if cur:
        batches.append(cur)
    return batches


def _pick(entry: dict) -> dict:
    lic = entry.get("license") or {}
    topics = entry.get("topics") or []
    return {
        "full_name": clean_text(str(entry.get("full_name", "")), 140),
        "stars": int(entry.get("stargazers_count") or 0),
        "pushed_at": clean_text(str(entry.get("pushed_at") or ""), 40) or None,
        "archived": bool(entry.get("archived")),
        "fork": bool(entry.get("fork")),
        "license": clean_text(str(lic.get("spdx_id") or ""), 40) or None,
        "language": clean_text(str(entry.get("language") or ""), 40) or None,
        "description": clean_text(str(entry.get("description") or ""), 500),
        "topics": [clean_text(str(t), 50) for t in topics[:20]],
    }


def fetch_github(repos: list[str], cache: dict, search: SearchFn = gh_search, *,
                 pause: float = SEARCH_PAUSE_S, log: Callable[[str], None] = lambda m: None,
                 save: Callable[[], None] = lambda: None) -> int:
    """Query repos not in the cache. Returns number of search calls made."""
    todo = sorted({r for r in repos if r.lower() not in cache["repos"] and r.lower() not in cache["missing"]},
                  key=str.lower)
    calls = 0
    queue = batch_queries(todo)
    while queue:
        batch = queue.pop(0)
        query = " ".join(f"repo:{r}" for r in batch)
        if calls:
            time.sleep(pause)
        calls += 1
        try:
            data = search(query)
        except SearchError as exc:
            if exc.status == 422 and len(batch) > 1:
                mid = len(batch) // 2
                queue[:0] = [batch[:mid], batch[mid:]]
                log(f"422 → split batch of {len(batch)}")
                continue
            if exc.status == 422:
                cache["missing"][batch[0].lower()] = {"reason": "not searchable", "checked_at": _now()}
                continue
            if "rate limit" in str(exc).lower():
                log("rate limited; sleeping 60 s")
                time.sleep(60)
                queue.insert(0, batch)
                continue
            raise
        found = set()
        for entry in data.get("items", [])[:100]:
            picked = _pick(entry)
            key = picked["full_name"].lower()
            for r in batch:
                if r.lower() == key:
                    picked["fetched_at"] = _now()
                    cache["repos"][key] = picked
                    found.add(key)
        for r in batch:
            if r.lower() not in found:
                cache["missing"][r.lower()] = {"reason": "not in search results", "checked_at": _now()}
        log(f"batch {calls}: {len(found)}/{len(batch)} found")
        save()
    return calls


# --------------------------------------------------------------------------- Kali
def parse_kali_packages(path: Path) -> dict[str, dict]:
    """Return {github_repo_lower: {"package", "version"}} from a Kali ``Packages`` file."""
    out: dict[str, dict] = {}
    pkg = ver = home = None
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                _kali_add(out, pkg, ver, home)
                pkg = ver = home = None
                continue
            if line.startswith("Package: "):
                pkg = line[9:].strip()
            elif line.startswith("Version: "):
                ver = line[9:].strip()
            elif line.startswith("Homepage: "):
                home = line[10:].strip()
    _kali_add(out, pkg, ver, home)
    return out


def _kali_add(out: dict[str, dict], pkg: str | None, ver: str | None, home: str | None) -> None:
    if not (pkg and home):
        return
    repo = github_repo(home.strip().rstrip("/"))
    if not repo:
        return
    key = repo.lower()
    cur = out.get(key)
    # Prefer the "real" package over -doc/-dbgsym/-common helpers sharing the Homepage.
    if cur is None or (_kali_rank(pkg, key) < _kali_rank(cur["package"], key)):
        out[key] = {"package": pkg, "version": ver}


def _kali_rank(pkg: str, repo_key: str) -> int:
    name = repo_key.split("/")[1]
    if pkg == name or pkg in (f"python3-{name}", f"golang-{name}"):
        return 0
    if pkg.endswith(("-doc", "-dbgsym", "-common", "-data", "-dev")):
        return 2
    return 1


# --------------------------------------------------------------------------- PyPI
_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


def pypi_fetch(name: str) -> dict | None:
    if not _PYPI_NAME_RE.match(name):
        return None
    req = urllib.request.Request(f"https://pypi.org/pypi/{name}/json", headers={"User-Agent": USER_AGENT})
    try:
        # fixed https://pypi.org URL, name validated by _PYPI_NAME_RE
        with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310
            body = resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise
    if len(body) > MAX_RESPONSE_BYTES:
        raise RuntimeError("PyPI response too large")
    return json.loads(body)


def pypi_matches_repo(info: dict, repo: str) -> bool:
    """True when the PyPI project points back at the GitHub repo (avoids name squatting)."""
    needle = f"github.com/{repo.lower()}"
    urls = [str(info.get("home_page") or ""), str(info.get("project_url") or "")]
    urls += [str(v) for v in (info.get("project_urls") or {}).values()]
    for raw in urls:
        u = raw.strip().lower().rstrip("/").removesuffix(".git")
        idx = u.find(needle)
        if idx >= 0 and (len(u) == idx + len(needle) or u[idx + len(needle)] in "/#?"):
            return True
    return False


def fetch_pypi(repos: list[str], cache: dict, fetch: PypiFn = pypi_fetch, *,
               pause: float = PYPI_PAUSE_S) -> int:
    calls = 0
    for repo in repos:
        key = repo.lower()
        if key in cache["pypi"]:
            continue
        name = repo.split("/")[1]
        candidates = [name, name.lower().replace("_", "-")]
        result: dict | None = None
        for cand in dict.fromkeys(candidates):
            if calls:
                time.sleep(pause)
            calls += 1
            data = fetch(cand)
            if data and pypi_matches_repo(data.get("info") or {}, repo):
                info = data["info"]
                result = {"name": clean_text(str(info.get("name", cand)), 100),
                          "version": clean_text(str(info.get("version", "")), 50),
                          "requires_python": clean_text(str(info.get("requires_python") or ""), 50) or None}
                break
        cache["pypi"][key] = result or {"name": None}
    return calls


# --------------------------------------------------------------------------- apply
def apply(catalog: dict, cache: dict, kali: dict[str, dict] | None = None) -> dict:
    stats = {"github_items": 0, "enriched": 0, "missing": 0, "kali": 0, "pypi": 0}
    for item in catalog["items"]:
        gh = item.get("github")
        if not gh or not gh.get("repo"):
            continue
        stats["github_items"] += 1
        key = gh["repo"].lower()
        meta = cache["repos"].get(key)
        if meta:
            stats["enriched"] += 1
            item["github"] = {
                "repo": gh["repo"],
                "stars": meta["stars"],
                "pushed_at": meta["pushed_at"],
                "archived": meta["archived"],
                "license": meta["license"],
                "language": meta["language"],
                "fork": meta["fork"],
            }
        else:
            stats["missing"] += 1 if key in cache["missing"] else 0
            item["github"] = {"repo": gh["repo"], "stars": None, "pushed_at": None, "archived": None,
                              "license": None, "language": None, "fork": None,
                              "unavailable": key in cache["missing"]}
        packages = {}
        if kali and key in kali:
            packages["kali"] = kali[key]
            stats["kali"] += 1
        pypi = cache["pypi"].get(key)
        if pypi and pypi.get("name"):
            packages["pypi"] = {"name": pypi["name"], "version": pypi["version"]}
            stats["pypi"] += 1
        item["packages"] = packages or None
    catalog["source"]["enriched_at"] = _now()
    return stats


def _same_tool(item_name: str, gem: dict) -> bool:
    """Guard against upstream rows whose link points at an unrelated repo."""
    def norm(v: str) -> str:
        return re.sub(r"[^a-z0-9]+", "", v.lower()).removeprefix("python")
    name = norm(item_name)
    for cand in (str(gem.get("name", "")), str(gem.get("repo", "")).split("/")[-1]):
        c = norm(cand)
        if c and (c in name or name in c or difflib.SequenceMatcher(None, c, name).ratio() >= 0.75):
            return True
    return False


def annotate(catalog: dict, gems_doc: dict | None, integrations: dict | None) -> dict:
    """Apply curated integrations and hidden-gem recommendations (by GitHub repo)."""
    by_repo: dict[str, list[dict]] = {}
    for item in catalog["items"]:
        gh = item.get("github") or {}
        if gh.get("repo"):
            by_repo.setdefault(gh["repo"].lower(), []).append(item)
    counts = {"integrations": 0, "hidden_gems": 0}
    for repo, integ in ((integrations or {}).get("integrations") or {}).items():
        for item in by_repo.get(repo.lower(), []):
            item["integration"] = dict(integ)
            counts["integrations"] += 1
    for gem in (gems_doc or {}).get("gems", []):
        if gem.get("recommendation") not in ("module", "tool"):
            continue
        for item in by_repo.get(str(gem.get("repo", "")).lower(), []):
            if not _same_tool(item["name"], gem):
                continue        # upstream rows sometimes point at the wrong repo
            if "hidden-gem" not in item["flags"]:
                item["flags"] = sorted(set(item["flags"]) | {"hidden-gem"})
            if gem.get("integration"):
                item["integration"] = dict(gem["integration"])
            counts["hidden_gems"] += 1
    return counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Enrich catalog.json with GitHub/Kali/PyPI metadata")
    ap.add_argument("catalog")
    ap.add_argument("--cache", required=True)
    ap.add_argument("--kali-packages")
    ap.add_argument("--pypi", action="store_true", help="look up Python repos on PyPI")
    ap.add_argument("--offline", action="store_true", help="only apply cached data")
    ap.add_argument("--gems", help="hidden-gems.json to apply")
    ap.add_argument("--integrations", help="integrations.json to apply")
    args = ap.parse_args(argv)

    cat_path, cache_path = Path(args.catalog), Path(args.cache)
    catalog = json.loads(cat_path.read_text(encoding="utf-8"))
    cache = load_cache(cache_path)
    repos = [i["github"]["repo"] for i in catalog["items"] if i.get("github") and i["github"].get("repo")]

    def log(msg: str) -> None:
        print(msg, file=sys.stderr)

    if not args.offline:
        fetch_github(repos, cache, log=log, save=lambda: save_cache(cache_path, cache))
        save_cache(cache_path, cache)
        if args.pypi:
            py = [r for r in dict.fromkeys(repos)
                  if (cache["repos"].get(r.lower()) or {}).get("language") == "Python"]
            fetch_pypi(py, cache)
            save_cache(cache_path, cache)
    kali = parse_kali_packages(Path(args.kali_packages)) if args.kali_packages else None
    stats = apply(catalog, cache, kali)
    gems = json.loads(Path(args.gems).read_text(encoding="utf-8")) if args.gems else None
    integ = json.loads(Path(args.integrations).read_text(encoding="utf-8")) if args.integrations else None
    stats.update(annotate(catalog, gems, integ))
    cat_path.write_text(json.dumps(catalog, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    log(json.dumps(stats))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
