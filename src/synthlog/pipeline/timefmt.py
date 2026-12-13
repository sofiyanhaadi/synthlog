"""Read and write time values in the text format a profile's time generator produces.

`TimeFmt` understands the strftime patterns profiles use (`%Y %m %b %d %H %M %S %f %L %z`, plus
`%%` and literal text). It parses a value into a `Parsed` and writes a `Parsed` back with a
new wall time in exactly the same textual shape: same pattern, same number of fractional
digits, same zone text. Digits past a microsecond (Windows writes seven) are kept as they were.

Times are naive wall-clock values plus the zone text the value carried, if any; shifting a
value is plain addition, which is all `replay --retime` needs (zones are fixed offsets).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from synthlog.profiles.schema import FieldSpec

_DEFAULT_FMT = "%Y-%m-%dT%H:%M:%S"
_ISO_FMT = f"{_DEFAULT_FMT}.%L"
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

# directive -> (regex, group name)
_NUMBERS = {
    "Y": r"(?P<Y>\d{4})",
    "m": r"(?P<m>\d{2})",
    "b": rf"(?P<b>{'|'.join(_MONTHS)})",
    "d": r"(?P<d>[ \d]\d)",
    "H": r"(?P<H>\d{2})",
    "M": r"(?P<M>\d{2})",
    "S": r"(?P<S>\d{2})",
    "L": r"(?P<L>\d{3})",
    "f": r"(?P<f>\d{1,9})",
    "g": r"(?P<f>\d{7})",  # `%f0`: seven digits, the last one is kept as it was
    "z": r"(?P<z>Z|[+-]\d{2}(?::?\d{2})?)",
}
_ZONE = re.compile(r"^([+-])(\d{2}):?(\d{2})?$")


class UnsupportedFormat(ValueError):
    """The strftime pattern uses a directive replay cannot read back."""


@dataclass(frozen=True)
class Parsed:
    """One time value: its wall clock and the text details needed to write it again."""

    wall: datetime  # naive; a missing date is 2000-01-01, a missing time 00:00:00
    offset: timedelta | None = None  # the zone the text carried, None when it has none
    zone_text: str = ""
    fraction_digits: int = 0  # digits of `%f` as read
    spare: str = ""  # fraction digits beyond the microsecond, as read
    space_day: bool = False  # a one-digit day was padded with a space (`Aug  6`)

    def with_wall(self, wall: datetime) -> Parsed:
        return replace(self, wall=wall)


def zone_offset(text: str) -> timedelta:
    """`Z`, `+0700`, `-05:30` or `+07` as an offset."""
    if text == "Z":
        return timedelta(0)
    match = _ZONE.match(text)
    if match is None:
        raise ValueError(f"invalid zone '{text}'")
    delta = timedelta(hours=int(match[2]), minutes=int(match[3] or 0))
    return -delta if match[1] == "-" else delta


class TimeFmt:
    """A strftime pattern as a reader and a writer of one time text."""

    def __init__(self, fmt: str) -> None:
        self.fmt = fmt
        self._tokens: list[tuple[str, str]] = []  # ("lit", text) or ("dir", letter)
        i = 0
        literal: list[str] = []

        def flush() -> None:
            if literal:
                self._tokens.append(("lit", "".join(literal)))
                literal.clear()

        while i < len(fmt):
            char = fmt[i]
            if char != "%":
                literal.append(char)
                i += 1
                continue
            letter = fmt[i + 1 : i + 2]
            i += 2
            if letter == "%":
                literal.append("%")
            elif letter in _NUMBERS and letter != "g":
                flush()
                if letter == "f" and fmt.startswith("0", i):
                    letter, i = "g", i + 1
                self._tokens.append(("dir", letter))
            else:
                raise UnsupportedFormat(f"unsupported directive '%{letter}' in '{fmt}'")
        flush()
        letters = {value for kind, value in self._tokens if kind == "dir"}
        self.has_date = {"Y", "d"} <= letters and bool({"m", "b"} & letters)
        self.has_time = "H" in letters
        if "b" in letters and not self.has_date:
            raise UnsupportedFormat(f"'{fmt}' has a month but not a full date")
        if not (self.has_date or self.has_time):
            raise UnsupportedFormat(f"'{fmt}' has neither a date nor a time")
        pattern = "".join(
            re.escape(value) if kind == "lit" else _NUMBERS[value] for kind, value in self._tokens
        )
        self._regex = re.compile(pattern)

    def parse(self, text: str) -> Parsed | None:
        """The value in `text` (the whole text must match), or None."""
        match = self._regex.fullmatch(text)
        if match is None:
            return None
        got = match.groupdict()
        try:
            wall = datetime(
                int(got.get("Y") or 2000),
                _MONTHS.index(got["b"]) + 1 if got.get("b") else int(got.get("m") or 1),
                int(got.get("d") or 1),
                int(got.get("H") or 0),
                int(got.get("M") or 0),
                int(got.get("S") or 0),
            )
        except ValueError:
            return None
        digits, spare = "", ""
        if got.get("f"):
            digits = got["f"]
            wall += timedelta(microseconds=int(digits[:6].ljust(6, "0")))
            spare = digits[6:]
        elif got.get("L"):
            wall += timedelta(milliseconds=int(got["L"]))
        zone = got.get("z") or ""
        offset = zone_offset(zone) if zone else None
        space_day = (got.get("d") or "").startswith(" ")
        return Parsed(wall, offset, zone, len(digits), spare, space_day)

    def render(self, parsed: Parsed, wall: datetime) -> str:
        """The text of `wall`, shaped like the value `parsed` was read from."""
        out: list[str] = []
        for kind, value in self._tokens:
            if kind == "lit":
                out.append(value)
            elif value == "Y":
                out.append(f"{wall.year:04d}")
            elif value == "L":
                out.append(f"{wall.microsecond // 1000:03d}")
            elif value == "f":
                digits = f"{wall.microsecond:06d}" + parsed.spare
                width = parsed.fraction_digits or 6
                out.append(digits[:width].ljust(width, "0"))
            elif value == "g":
                out.append(f"{wall.microsecond:06d}{parsed.spare or '0'}")
            elif value == "z":
                out.append(parsed.zone_text)
            elif value == "d" and parsed.space_day:
                out.append(f"{wall.day:2d}")
            elif value == "b":
                out.append(_MONTHS[wall.month - 1])
            else:
                out.append(f"{getattr(wall, _ATTRS[value]):02d}")
        return "".join(out)


_ATTRS = {"m": "month", "d": "day", "H": "hour", "M": "minute", "S": "second"}


def fmt_for(spec: FieldSpec) -> TimeFmt | None:
    """The reader of a `time.local`, `time.utc`, `time.iso` or `time.iso_local` field.

    None for any other field. Raises UnsupportedFormat for a pattern replay cannot read.
    """
    if spec.gen in ("time.local", "time.utc"):
        return TimeFmt(spec.fmt or _DEFAULT_FMT)
    if spec.gen == "time.iso":
        return TimeFmt(f"{_ISO_FMT}Z")
    if spec.gen == "time.iso_local":
        return TimeFmt(f"{_ISO_FMT}%z")
    return None


_ISO_TEXT = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}(?::?\d{2})?)?$"
)


def parse_iso(text: str) -> tuple[TimeFmt, Parsed] | None:
    """An ISO 8601 timestamp (the RFC 5424 header's) with its reader, or None."""
    match = _ISO_TEXT.match(text)
    if match is None:
        return None
    reader = TimeFmt(_DEFAULT_FMT + (".%f" if match[1] else "") + ("%z" if match[2] else ""))
    parsed = reader.parse(text)
    return (reader, parsed) if parsed is not None else None


def combine(date_part: Parsed, time_part: Parsed) -> datetime:
    """The date of one value and the time of day of another, as one wall time."""
    return datetime.combine(date_part.wall.date(), time_part.wall.time())
