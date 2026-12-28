#!/usr/bin/env python3
"""No picture with a logo of Kali or OffSec in the image (HARDENING #73).

  check-pictures.py LIST LISTING

LIST is os/overlay/includes.chroot/etc/dpkg/dpkg.cfg.d/osint-brand, LISTING the output of "unsquashfs -lln" without the
name of the top directory. Two paths of the list are there on purpose, with our own pictures. A second rule looks for
new names that the list does not have yet."""
import re
import sys
from fnmatch import fnmatchcase
from pathlib import Path

OURS = {"/usr/share/backgrounds/kali-16x9/default", "/usr/share/kali-themes/face-root.svg"}
OURS_TREE = "/usr/local/share/icons/"
NEW = re.compile(r"(?i)/[^/]*(kali|offsec|offensive)[^/]*(logo|dragon|emblem|wallpaper)[^/]*\.(png|svg|jpe?g|bmp|webp|icon)$"
                 r"|/(backgrounds|wallpapers|plymouth/themes)/kali[^/]*/.*\.(png|svg|jpe?g|webp)$")


def names(listing):
    """(is a directory, path) of each line; a link has "path -> target"."""
    for line in listing.splitlines():
        parts = line.split(None, 5)
        if len(parts) == 6 and parts[5].startswith("/"):
            yield parts[0].startswith("d"), parts[5].split(" -> ")[0]


def left(patterns, listing):
    return [p for folder, p in names(listing) if not folder and p not in OURS and not p.startswith(OURS_TREE)
            and (any(fnmatchcase(p, x) for x in patterns) or NEW.search(p))]


def main():
    patterns = re.findall(r"(?m)^path-exclude=(/\S+)$", Path(sys.argv[1]).read_text(encoding="utf-8"))
    listing = Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace")
    count = sum(1 for _ in names(listing))
    if len(patterns) < 20 or count < 1000:
        print(f"cannot check: {len(patterns)} patterns, {count} files")
        return 1
    found = left(patterns, listing)
    print(f"{len(found)} pictures of Kali: {' '.join(found[:4])}" if found else f"no logo of Kali among {count} files")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
