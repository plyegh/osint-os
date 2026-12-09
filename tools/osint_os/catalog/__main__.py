"""Rebuild data/catalog/catalog.json reproducibly.

    python3 -m osint_os.catalog build --readme README.md --commit <sha> \
        [--kali-packages /path/Packages] [--online] [--pypi]

Without ``--online`` only the committed GitHub/PyPI cache is used (no network).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import enrich, parser, stats

DATA = Path(__file__).resolve().parents[3] / "data" / "catalog"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m osint_os.catalog")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="parse README, apply cache/annotations, write catalog.json")
    b.add_argument("--readme", required=True)
    b.add_argument("--commit", default="unknown")
    b.add_argument("--out", default=str(DATA / "catalog.json"))
    b.add_argument("--cache", default=str(DATA / "github-cache.json"))
    b.add_argument("--gems", default=str(DATA / "hidden-gems.json"))
    b.add_argument("--integrations", default=str(DATA / "integrations.json"))
    b.add_argument("--kali-packages")
    b.add_argument("--online", action="store_true", help="query GitHub search for uncached repos")
    b.add_argument("--pypi", action="store_true", help="with --online: also look up PyPI")
    s = sub.add_parser("stats", help="print catalog statistics")
    s.add_argument("--catalog")
    args = ap.parse_args(argv)

    if args.cmd == "stats":
        from . import load
        out = stats(load(args.catalog))
        out.pop("source", None)
        print(json.dumps(out, indent=1, ensure_ascii=False))
        return 0

    cat = parser.build_catalog(parser.read_readme(args.readme), commit=args.commit)
    cache_path = Path(args.cache)
    cache = enrich.load_cache(cache_path)
    repos = [i["github"]["repo"] for i in cat["items"] if i.get("github")]
    if args.online:
        enrich.fetch_github(repos, cache, log=lambda m: print(m, file=sys.stderr),
                            save=lambda: enrich.save_cache(cache_path, cache))
        if args.pypi:
            py = [r for r in dict.fromkeys(repos) if (cache["repos"].get(r.lower()) or {}).get("language") == "Python"]
            enrich.fetch_pypi(py, cache)
        enrich.save_cache(cache_path, cache)
    if args.kali_packages:
        wanted = {r.lower() for r in repos}
        kali = {k: v for k, v in enrich.parse_kali_packages(Path(args.kali_packages)).items() if k in wanted}
        cache["kali"] = kali          # cached so builds without a Packages file stay identical
        enrich.save_cache(cache_path, cache)
    else:
        kali = cache.get("kali") or None
    st = enrich.apply(cat, cache, kali)
    gems = json.loads(Path(args.gems).read_text(encoding="utf-8")) if Path(args.gems).is_file() else None
    integ = (json.loads(Path(args.integrations).read_text(encoding="utf-8"))
             if Path(args.integrations).is_file() else None)
    st.update(enrich.annotate(cat, gems, integ))
    Path(args.out).write_text(json.dumps(cat, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(st), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
