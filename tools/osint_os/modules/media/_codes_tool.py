"""osint-codes: reads QR, Data Matrix, Aztec, PDF417 and bar codes in one grey picture (zxing-cpp).

Usage: ``osint-codes FILE`` where FILE is a binary PGM (P5, 8 bit) in the current directory. Prints one
JSON object. Runs in the engine's sandbox without network, in its own environment (zxing-cpp only), and
imports nothing from osint_os: installer/ copies this file. The caller (media.codes) decides what is kept.
"""
import json
import re
import sys

NAME = "osint-codes"
MAX_PIXELS = 40_000_000
MAX_CODES = 50
MAX_TEXT = 4096         # bytes of UTF-8 per code
_HEADER = re.compile(rb"P5\s(\d{1,6})\s(\d{1,6})\s255\s")
# Left out: formats that films, lorries and factories use and that patterns in photographs imitate.
FORMATS = ("QRCode", "MicroQRCode", "RMQRCode", "DataMatrix", "Aztec", "PDF417", "MicroPDF417", "MaxiCode",
           "EAN13", "EAN8", "UPCA", "UPCE", "Code128", "Code39", "Code93", "ITF", "Codabar",
           "DataBar", "DataBarExp")


class Refused(Exception):
    """The input is not what the engine promises to give."""


def load(path):
    """(pixels, width, height) of a PGM; nothing is allocated from the numbers in its header."""
    with open(path, "rb") as fh:
        data = fh.read(MAX_PIXELS + 64)
    m = _HEADER.match(data[:32])
    if not m:
        raise Refused("not a binary PGM with 8 bits")
    width, height = int(m[1]), int(m[2])
    if not width or not height or width * height > MAX_PIXELS:
        raise Refused(f"unusable size {width}x{height}")
    if len(data) != m.end() + width * height:
        raise Refused("the file does not have the size its header says")
    return memoryview(data)[m.end():], width, height


def cut(text):
    raw = text.encode("utf-8", "replace")
    return raw[:MAX_TEXT].decode("utf-8", "ignore"), len(raw) > MAX_TEXT


def text_of(code, zx):
    """The text of a code, or None for bytes. zxing calls a text with one control character binary."""
    if code.content_type not in (zx.ContentType.Binary, zx.ContentType.Mixed, zx.ContentType.UnknownECI):
        return code.text
    try:
        text = code.bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if sum(c.isprintable() for c in text) * 5 >= len(text) * 4 else None


def read(path):
    import zxingcpp as zx

    pixels, width, height = load(path)
    formats = zx.barcode_formats_from_str(",".join(FORMATS))
    image = pixels.cast("B", (height, width))
    out, more, seen = [], False, set()
    for code in zx.read_barcodes(image, formats=formats, text_mode=zx.TextMode.Plain):
        key = (code.format.name, code.bytes)
        if not code.valid or key in seen:
            continue
        seen.add(key)
        if len(out) == MAX_CODES:
            more = True
            break
        text = text_of(code, zx)
        short, long = cut(text or "")
        at = code.position
        corners = (at.top_left, at.top_right, at.bottom_left, at.bottom_right)
        left, top = min(p.x for p in corners), min(p.y for p in corners)
        out.append({"format": code.format.name, "text": short, "cut": long, "binary": text is None,
                    "size": len(code.bytes), "x": left, "y": top, "h": max(p.y for p in corners) - top})
    return {"codes": out, "more": more, "width": width, "height": height}


def main(argv):
    args = argv[1:]
    if args[:1] == [NAME]:          # the launcher of installer/ passes the command name first
        args = args[1:]
    if args == ["--help"]:          # the installer's test: the library loads
        import zxingcpp  # noqa: F401
        print(f"usage: {NAME} FILE")
        return 0
    if len(args) != 1 or args[0].startswith("-") or "/" in args[0]:
        print(f"usage: {NAME} FILE", file=sys.stderr)
        return 2
    try:
        result = read(args[0])
    except (Refused, OSError, ValueError) as e:
        print(f"{NAME}: {str(e)[:300]}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
