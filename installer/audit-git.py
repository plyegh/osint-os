#!/usr/bin/env python3
"""Advisories that OSV ties to the Git repository of a library, not to its name on PyPI (role 9; run by
audit-locks.sh).

    audit-git.py [--json FILE] [--ignore "ID name version"]... <lock>...

pip-audit asks by package name and does not see these: CVE records whose only affected range is one of Git
commits. Asks PyPI for the GitHub repositories of every pinned version, and OSV for that repository with
that version. Exit 1: an advisory names a fix, or the newest release is not among the affected versions.
Others are printed and do not fail (docs/guidelines.md 7.5): there is nothing to update to. Exit 2:
something could not be asked, which is not "nothing found". Sends names and versions of the public packages,
nothing else.
"""

from __future__ import annotations

import argparse
import json
import re
import runpy
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

parse_lock = runpy.run_path(str(Path(__file__).resolve().parent / "check-tools-lock.py"))["parse_lock"]
MAX_ANSWER = 50_000_000
GITHUB = re.compile(r"https?://(?:www\.)?github\.com/([\w.-]+)/([\w.-]+)")


def fetch(url: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body else None
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json", "User-Agent": "python"}
    )
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=60) as r:  # noqa: S310  # nosec B310 - fixed https hosts below
                return json.loads(r.read(MAX_ANSWER))
        except (OSError, ValueError):
            if attempt == 2:
                raise
    raise AssertionError


def repositories(info: dict) -> set[str]:
    links = [*(info.get("project_urls") or {}).values(), info.get("home_page") or ""]
    found = {m.groups() for link in links if (m := GITHUB.match(link))}
    return {
        f"https://github.com/{owner}/{name.removesuffix('.git')}".lower()
        for owner, name in found
        if owner != "sponsors"
    }


def has_fix(advisory: dict) -> bool:
    return any(
        "fixed" in event
        for a in advisory.get("affected", [])
        for r in a.get("ranges", [])
        for event in r.get("events", [])
    )


def advisories(repos: list[str], version: str, get) -> dict[str, dict]:
    found: dict[str, dict] = {}
    for repo in repos:
        for tag in (version, f"v{version}"):
            body = {"package": {"ecosystem": "GIT", "name": repo}, "version": tag}
            while True:
                answer = get("https://api.osv.dev/v1/query", body)
                found |= {v["id"]: v for v in answer.get("vulns", []) if not v.get("withdrawn")}
                if not answer.get("next_page_token"):
                    break
                body = body | {"page_token": answer["next_page_token"]}
    return found


def ask(pin: tuple[str, str], get=fetch) -> dict:
    name, version = pin
    repos = sorted(repositories(get(f"https://pypi.org/pypi/{name}/{version}/json")["info"]))
    found = advisories(repos, version, get)
    newest, still = version, found
    if any(not has_fix(v) for v in found.values()):
        newest = get(f"https://pypi.org/pypi/{name}/json")["info"]["version"]
        still = found if newest == version else advisories(repos, newest, get)
    return {
        "name": name,
        "version": version,
        "newest": newest,
        "repositories": repos,
        "advisories": [
            {
                "id": i,
                "aliases": v.get("aliases") or [],
                "summary": str(v.get("summary") or v.get("details") or "")[:200],
                "fix": has_fix(v) or i not in still,
            }
            for i, v in sorted(found.items())
        ],
    }


def report(results: list[dict], ignored: set[tuple[str, str, str]]) -> int:
    rc, unknown = 0, [r["name"] for r in results if not r["repositories"]]
    for r in results:
        for a in r["advisories"]:
            if any((i, r["name"], r["version"]) in ignored for i in (a["id"], *a["aliases"])):
                said = "reviewed, ignored"
            elif a["fix"]:
                said, rc = "FIX AVAILABLE", 1
            else:
                said = "no fix yet"
            print(f"audit-git: {r['name']} {r['version']}: {a['id']} ({said}): {ascii(a['summary'])[1:-1]}")
    print(
        f"audit-git: {len(results)} pins asked by Git repository"
        + (f"; without a repository on PyPI, not asked: {', '.join(unknown)}" if unknown else "")
    )
    return rc


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--json", type=Path)
    p.add_argument("--ignore", action="append", default=[])
    p.add_argument("locks", nargs="+", type=Path)
    args = p.parse_args(argv)
    pins = sorted({(name, version) for lock in args.locks for name, (version, _) in parse_lock(lock).items()})
    try:
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(ask, pins))
    except (OSError, ValueError, KeyError) as e:
        print(f"audit-git: could not ask PyPI or OSV: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    if args.json:
        args.json.write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")
    return report(results, {tuple(x.split()) for x in args.ignore})


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
