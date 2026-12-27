"""media.sun — where the sun stood and where shadows fell, for a position and a day (offline).

Equations of the NOAA solar calculator (https://gml.noaa.gov/grad/solcalc/calcdetails.html, after
Meeus, *Astronomical Algorithms*), including its approximate refraction. Checked in the tests against
the worked example of NREL/TP-560-34302 and against ``astral``; good to well under 0.5 degree for
1900-2100. Flat horizon, no mountains or buildings.

The moment is taken from the entity's attributes (``time``, ``datetime``, ``gps_time``, ``taken``,
``date``: ISO 8601 or EXIF ``YYYY:MM:DD HH:MM:SS``, or a date alone), else it is now. A time
without a zone is ambiguous, so only its date is used (``gps_time`` is UTC by definition). The table has one
row per hour (UTC) of the local day at that longitude.
"""

from __future__ import annotations

import math
import re
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import mk
from ._notes import say

YEARS = range(1900, 2101)
MIN_ELEVATION = 0.5  # below this a shadow is too long and too uncertain to state a ratio
_TIME_KEYS = ("time", "datetime", "gps_time", "taken", "date")     # ``taken``: a photo without a zone
_WHEN = re.compile(r"(\d{4})[:-](\d{2})[:-](\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d{1,9})?"
                   r" ?(Z|[+-]\d{2}:?\d{2})?)?")


def _day(moment: datetime) -> tuple[float, float]:
    """(solar declination in degrees, equation of time in minutes)."""
    jc = (moment.timestamp() / 86400 + 2440587.5 - 2451545) / 36525
    mean_long = math.radians((280.46646 + jc * (36000.76983 + jc * 0.0003032)) % 360)
    anomaly = math.radians(357.52911 + jc * (35999.05029 - 0.0001537 * jc))
    ecc = 0.016708634 - jc * (0.000042037 + 0.0000001267 * jc)
    center = (math.sin(anomaly) * (1.914602 - jc * (0.004817 + 0.000014 * jc))
              + math.sin(2 * anomaly) * (0.019993 - 0.000101 * jc) + math.sin(3 * anomaly) * 0.000289)
    omega = math.radians(125.04 - 1934.136 * jc)
    apparent = mean_long + math.radians(center - 0.00569 - 0.00478 * math.sin(omega))
    obliq = math.radians(23 + (26 + (21.448 - jc * (46.815 + jc * (0.00059 - jc * 0.001813))) / 60) / 60
                         + 0.00256 * math.cos(omega))
    decl = math.degrees(math.asin(math.sin(obliq) * math.sin(apparent)))
    y = math.tan(obliq / 2) ** 2
    eot = 4 * math.degrees(
        y * math.sin(2 * mean_long) - 2 * ecc * math.sin(anomaly)
        + 4 * ecc * y * math.sin(anomaly) * math.cos(2 * mean_long)
        - 0.5 * y * y * math.sin(4 * mean_long) - 1.25 * ecc * ecc * math.sin(2 * anomaly))
    return decl, eot


def _refraction(elevation: float) -> float:
    if elevation > 85:
        return 0.0
    t = math.tan(math.radians(elevation))
    if elevation > 5:
        sec = 58.1 / t - 0.07 / t**3 + 0.000086 / t**5
    elif elevation > -0.575:
        sec = 1735 + elevation * (-518.2 + elevation * (103.4 + elevation * (-12.79 + elevation * 0.711)))
    else:
        sec = -20.774 / t
    return sec / 3600


def sun_position(lat: float, lon: float, moment: datetime) -> tuple[float, float]:
    """(azimuth clockwise from north, apparent elevation) in degrees; ``moment`` has a time zone."""
    utc = moment.astimezone(UTC)
    decl_deg, eot = _day(utc)
    minutes = utc.hour * 60 + utc.minute + utc.second / 60
    hour_angle = math.radians((minutes + eot + 4 * lon) / 4 - 180)
    phi, decl = math.radians(lat), math.radians(decl_deg)
    sin_el = math.sin(phi) * math.sin(decl) + math.cos(phi) * math.cos(decl) * math.cos(hour_angle)
    elevation = math.degrees(math.asin(max(-1.0, min(1.0, sin_el))))
    azimuth = 180 + math.degrees(math.atan2(
        math.sin(hour_angle), math.cos(hour_angle) * math.sin(phi) - math.tan(decl) * math.cos(phi)))
    return azimuth % 360, elevation + _refraction(elevation)


def shadow(lat: float, lon: float, moment: datetime) -> dict[str, Any]:
    az, el = sun_position(lat, lon, moment)
    out: dict[str, Any] = {"utc": moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                           "azimuth_deg": round(az, 1) % 360, "elevation_deg": round(el, 1)}
    if el >= MIN_ELEVATION:
        out["shadow_azimuth_deg"] = round((az + 180) % 360, 1) % 360
        out["shadow_ratio"] = round(1 / math.tan(math.radians(el)), 2) if el < 90 else 0.0
    return out


def solar_noon(lon: float, local_day: datetime) -> datetime:
    """Moment (UTC) the sun is highest on the local day that starts at ``local_day`` (UTC)."""
    noon = local_day + timedelta(hours=12)
    midnight = noon.replace(hour=0, minute=0, second=0, microsecond=0)
    minutes = 720 - 4 * lon - _day(noon)[1]
    best = midnight + timedelta(minutes=minutes)
    while best < local_day:
        best += timedelta(days=1)
    while best >= local_day + timedelta(days=1):
        best -= timedelta(days=1)
    return best


def parse_when(value: Any, *, utc: bool = False) -> tuple[datetime, bool] | None:
    """(moment, exact) from an attribute; ``exact`` is False when only the date can be used."""
    m = _WHEN.fullmatch(value.strip()) if isinstance(value, str) else None
    if m is None:
        return None
    y, mo, d = int(m[1]), int(m[2]), int(m[3])
    try:
        zone = m[7] or ("Z" if utc else None)
        if m[4] is None or zone is None:
            return datetime(y, mo, d, 12, tzinfo=UTC), False
        tz: timezone = UTC
        if zone != "Z":
            off = timedelta(hours=int(zone[1:3]), minutes=int(zone[-2:]))
            tz = timezone(-off if zone[0] == "-" else off)
        return datetime(y, mo, d, int(m[4]), int(m[5]), min(59, int(m[6] or 0)), tzinfo=tz), True
    except ValueError:
        return None


class SunPosition(Module):
    name = "media.sun"
    title = "Sun and shadows"
    title_ko = "태양 위치와 그림자"
    description = (
        "Sun direction and height, shadow direction and length ratio for every hour of a day at a "
        "position (NOAA equations, offline). Uses the time or date stored with the position, else today."
    )
    description_ko = (
        "좌표와 날짜로 태양의 방위각과 고도, 그림자 방향과 길이 비율을 시간별로 계산합니다"
        "(NOAA 공식, 오프라인). 좌표에 시각이나 날짜가 있으면 그 날짜를, 없으면 오늘을 씁니다."
    )
    category = "media"
    input_types = frozenset({"geo"})
    output_types = frozenset({"geo"})
    level = "passive"
    hosts = ()
    timeout = 10.0
    catalog_refs = ()
    volatile_attrs = ("*",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        lat, lon = (float(x) for x in entity.value.split(","))
        moment, exact, basis = datetime.now(UTC).replace(microsecond=0), True, "now"
        for key in _TIME_KEYS:
            got = parse_when(entity.attrs.get(key), utc=key == "gps_time")
            if got:
                (moment, exact), basis = got, key
                break
        if moment.year not in YEARS:
            raise ModuleError(f"no sun position for the year {moment.year} (1900 to 2100 only)",
                              code="bad_input")
        shift = timedelta(hours=round(lon / 15))
        local = moment.astimezone(UTC) + shift if exact else moment
        day = local.replace(hour=0, minute=0, second=0, microsecond=0)
        start = day - shift
        sun: dict[str, Any] = {
            "date": day.strftime("%Y-%m-%d"),
            "time_from": basis,
            "solar_noon": shadow(lat, lon, solar_noon(lon, start)),
            "hours": [shadow(lat, lon, start + timedelta(hours=h)) for h in range(24)],
            "method": "NOAA solar calculator equations; flat horizon; directions clockwise from true north; "
                      "shadow ratio = shadow length / object height",
        }
        if exact:
            sun["at"] = shadow(lat, lon, moment)
        if basis == "now":
            yield say("sun_today")
        elif not exact:
            yield say("sun_date_only")
        upd = mk("geo", entity.value, self.name, sun=sun)
        if upd:
            yield upd
