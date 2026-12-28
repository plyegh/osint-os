#!/usr/bin/env python3
"""The text of a release and its complete list of checksums (role 9; docs/releases/1.0.1.md, P2).

    page.py --version X.Y.Z --repo OWNER/NAME --parts DIR --out DIR [--changelog FILE] [--no-attestation]

DIR has one directory for each job that made files (artifacts release-sums-*): SHA256SUMS and SHA512SUMS, and
beside them *.size.txt and *.gate.txt of the images, "from" of the update, plan.json and the index of the
sources. Writes SHA256SUMS, SHA512SUMS and notes.md (from notes.md.in). Stops when a file that belongs to a
release is not in the lists, above all a part of the sources, or when CHANGELOG.md has no section for this
version:

    ## 1.0.1 (2026-12-28)      newest first
    ### Security
    - text
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
HEADING = re.compile(r"## (\d+\.\d+\.\d+) \((\d{4}-\d{2}-\d{2})\)")
LIMIT = 125_000  # GitHub, characters of a release text
COMPLETE = "The complete corresponding source for every such package"  # only said when nothing is left out


class Problem(SystemExit):
    def __init__(self, text: str):
        super().__init__(f"page: {text}")


def merge(parts: Path, kind: str) -> dict[str, str]:
    """File name -> hash, of all lists of one kind."""
    out: dict[str, str] = {}
    length = {"SHA256SUMS": 64, "SHA512SUMS": 128}[kind]
    for path in sorted(parts.glob(f"*/{kind}")):
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.fullmatch(rf"([0-9a-f]{{{length}}}) [ *]([A-Za-z0-9][A-Za-z0-9._-]*)", line)
            if not m:
                raise Problem(f"bad line in {path}: {line!r}")
            if m[2] in out:
                raise Problem(f"{m[2]} is in two lists")
            out[m[2]] = m[1]
    return out


def one(parts: Path, pattern: str) -> Path:
    found = list(parts.glob(f"*/{pattern}"))
    if len(found) != 1:
        raise Problem(f"{len(found)} files {pattern}, not one")
    return found[0]


def check_complete(names: set[str], version: str, plan: dict) -> None:
    if plan["version"] != version:
        raise Problem(f"the sources are those of {plan['version']}")
    sources = f"osint-os-{version}-sources"
    archives = {f"{sources}-{n}.tar" for n in plan["parts"]}
    needed = {f"osint-os-{version}-{a}.{x}" for a in ("amd64", "arm64") for x in ("iso", "sources.tsv")}
    needed |= {f"osint-os-update-{version}.tar.gz", f"osint-os-update-{version}.tar.gz.sha256"}
    needed |= archives | {f"{sources}.index.tsv"}
    if not archives or needed - names:
        raise Problem(f"not complete, missing: {', '.join(sorted(needed - names)) or 'all sources'}")
    if extra := {n for n in names if re.search(r"-sources-\d+\.tar$", n)} - archives:
        raise Problem(f"not in the plan of the sources: {', '.join(sorted(extra))}")


def sections(changelog: str) -> list[tuple[str, str, str]]:
    """[(version, date, text)], as in the file."""
    out: list[tuple[str, str, list[str]]] = []
    for line in changelog.splitlines():
        if line.startswith("## "):
            m = HEADING.fullmatch(line.rstrip())
            if not m:
                raise Problem(f"heading in the changelog is not '## X.Y.Z (YYYY-MM-DD)': {line}")
            out.append((m[1], m[2], []))
        elif out:
            out[-1][2].append(line.rstrip())
    versions = [tuple(map(int, v.split("."))) for v, _, _ in out]
    if versions != sorted(set(versions), reverse=True):
        raise Problem("the versions in the changelog are not newest first, each once")
    return [(v, d, "\n".join(text).strip("\n")) for v, d, text in out]


def gate(parts: Path, version: str) -> str:
    counts = []
    for arch in ("amd64", "arm64"):
        text = one(parts, f"osint-os-{version}-{arch}.gate.txt").read_text(encoding="utf-8")
        m = re.search(r"^BLOCK: (\d+) +WAIT: (\d+)$", text, re.M)
        if not m or m[1] != "0":
            raise Problem(f"the release gate of {arch} did not pass")
        counts.append(f"{int(m[2]):,} for {arch}")
    return " and ".join(counts)


def notes(a: argparse.Namespace, sums: dict[str, str], plan: dict) -> str:
    v, tag = a.version, f"v{a.version}"
    web = f"https://github.com/{a.repo}"
    files, tree = f"{web}/releases/download/{tag}", f"{web}/blob/{tag}"
    all_sections = sections(a.changelog.read_text(encoding="utf-8"))
    place = [s[0] for s in all_sections]
    if v not in place or not all_sections[place.index(v)][2]:
        raise Problem(f"CHANGELOG.md says nothing about {v}")
    here = place.index(v)

    def absolute(text: str) -> str:
        return re.sub(r"\]\((?!https?://|#|mailto:)(?:\./)?([^)\s]+)\)", rf"]({tree}/\1)", text)

    def size(arch: str) -> str:
        text = one(a.parts, f"osint-os-{v}-{arch}.size.txt").read_text(encoding="utf-8")
        return f"{int(re.search(r'^bytes=(\d+)$', text, re.M)[1]) / 1e9:.2f} GB"

    amd, arm = (f"osint-os-{v}-{arch}.iso" for arch in ("amd64", "arm64"))
    update, sources = f"osint-os-update-{v}.tar.gz", f"osint-os-{v}-sources"
    old = one(a.parts, "from").read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", old):
        raise Problem(f"bad previous version {old!r}")
    total = sum(f["size"] for part in plan["parts"].values() for e in part for f in e["files"]) / 1e9
    index = one(a.parts, f"{sources}.index.tsv").read_text(encoding="utf-8")
    left_out = sum(line.split("\t")[3:4] == ["NOT INCLUDED"] for line in index.splitlines())
    exception = f" Not included are {left_out} sources; the index has the reasons." if left_out else ""
    template = (HERE / "notes.md.in").read_text(encoding="utf-8")
    proof, none, template = template.split("\n=====\n")
    fields = {
        "changes": absolute(all_sections[here][2]),
        "repo": a.repo,
        "tag": tag,
        "files": files,
        "tree": tree,
        "amd": amd,
        "arm": arm,
        "update": update,
        "sources": sources,
        "old": old,
        "size_amd": size("amd64"),
        "size_arm": size("arm64"),
        "sum_amd": sums[amd],
        "sum_arm": sums[arm],
        "sum_update": sums[update],
        "waiting": gate(a.parts, v),
        "parts": len(plan["parts"]),
        "total": f"{total:.1f}",
        "source": "The source of these packages" if left_out else COMPLETE,
        "exception": exception,
    }
    fields["proof"] = (none if a.no_attestation else proof).format_map(fields)
    text = template.format_map(fields)
    older = [
        f"### {ver} ({date})\n\n{re.sub(r'^###', '####', absolute(body), flags=re.M)}\n"
        for ver, date, body in all_sections[here + 1 :]
    ]
    more = f"The rest is in [CHANGELOG.md]({tree}/CHANGELOG.md).\n"
    for n in range(len(older), -1, -1):
        shown = [*older[:n], *([more] if n < len(older) else [])]
        tail = "\n<details>\n<summary>Earlier versions</summary>\n\n" + "\n".join(shown) + "\n</details>\n"
        tail = tail if older else ""
        # GitHub may count what is outside the basic plane twice
        if len((text + tail).encode("utf-16-le")) // 2 <= LIMIT:
            return text + tail
    raise Problem(f"the text for {v} is longer than {LIMIT} characters")


def main(argv: list[str]) -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--parts", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--changelog", type=Path, default=HERE.parents[1] / "CHANGELOG.md")
    p.add_argument("--no-attestation", action="store_true")
    a = p.parse_args(argv)
    if not a.changelog.is_file():
        raise Problem(f"no {a.changelog}")
    sums, sums512 = merge(a.parts, "SHA256SUMS"), merge(a.parts, "SHA512SUMS")
    if sums.keys() != sums512.keys():
        raise Problem(f"SHA256SUMS and SHA512SUMS differ: {sorted(sums.keys() ^ sums512.keys())}")
    plan = json.loads(one(a.parts, "plan.json").read_text(encoding="utf-8"))
    check_complete(set(sums), a.version, plan)
    text = notes(a, sums, plan)
    a.out.mkdir(parents=True, exist_ok=True)
    for name, table in (("SHA256SUMS", sums), ("SHA512SUMS", sums512)):
        # the sources last: the release job takes them one by one, after it has uploaded and deleted the rest
        order = sorted(table, key=lambda n: (bool(re.search(r"-sources-\d+\.tar$", n)), n))
        (a.out / name).write_text("".join(f"{table[n]}  {n}\n" for n in order), encoding="utf-8")
    (a.out / "notes.md").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1:])
