"""Korean numbers that name a business. One helper for the detection of input and for pages."""
from __future__ import annotations

import re

BUSINESS = "business_number"    # ``role`` of a relation: the page names this Korean registration number
_FORM = re.compile(r"([0-9]{3})([- ]?)([0-9]{2})\2([0-9]{5})")
_WEIGHTS = (1, 3, 7, 1, 3, 7, 1, 3, 5)


def business_number(text: str) -> str | None:
    """A business registration number (사업자등록번호) as ``000-00-00000``, or None if ``text`` is not exactly
    one. The last digit is the check digit; the first three name a tax office and start at 101, so the
    ``000-00-00000`` of templates, whose check digit is right, is none."""
    m = _FORM.fullmatch(text.strip())
    if m is None or int(m[1]) < 101:
        return None
    digits = [int(c) for c in m[1] + m[3] + m[4]]
    total = sum(d * w for d, w in zip(digits, _WEIGHTS, strict=False)) + digits[8] * 5 // 10
    return f"{m[1]}-{m[3]}-{m[4]}" if (10 - total % 10) % 10 == digits[9] else None
