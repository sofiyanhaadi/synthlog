"""Find the time values of a log line and rewrite them shifted, touching nothing else.

The profile says which fields hold a time (`time.*` generators, with their `fmt`) and how the
line is built (envelope and body format). For one line this module

1. splits the envelope off and locates the value of every time field in the body (the span of
   text between the quotes, for a quoted value), using the same body parsers the shape check
   uses; the RFC 3164 and RFC 5424 header timestamps are located too;
2. reads each value in the shape its generator wrote it (`timefmt`);
3. on request writes the values again, shifted by one delta, each in exactly the text format it
   had. Everything outside those value spans is copied as it was.

Partial fields (a date in one field, the time of day in another: FortiGate) are read together
as one time, so a shift across midnight changes both. The RFC 3164 header has no year; it is
taken from the line's own body time. A line where any located time value cannot be read, or
where there is no time at all, is not retimable (`Retimer.analyze` returns None).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import NamedTuple

from synthlog.errors import InputError
from synthlog.pipeline.timefmt import (
    Parsed,
    TimeFmt,
    UnsupportedFormat,
    combine,
    fmt_for,
    parse_iso,
)
from synthlog.profiles.schema import (
    CefBody,
    CsvBody,
    Format,
    JsonBody,
    KvBody,
    LeefBody,
    Profile,
    TextBody,
    ValueSpec,
    XmlBody,
)
from synthlog.render.formats.wazuh_eventchannel import key_of
from synthlog.render.formats.xml import SYSTEM_PREFIX, data_name
from synthlog.validate.parsers import envelope
from synthlog.validate.parsers.cef import parse_cef
from synthlog.validate.parsers.csv import parse_csv
from synthlog.validate.parsers.json import scan_json
from synthlog.validate.parsers.kv import parse_kv
from synthlog.validate.parsers.leef import parse_leef
from synthlog.validate.parsers.text import parse_text
from synthlog.validate.references import LineError, parse_line

Span = tuple[int, int]
_EPOCH = datetime(1970, 1, 1)
_MICRO = timedelta(microseconds=1)
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_HEADER_3164 = re.compile(
    r"^(?:<\d{1,3}>)?((" + "|".join(_MONTHS) + r") ([ 0-3]?\d) (\d{2}):(\d{2}):(\d{2})) "
)
_PRI_5424 = re.compile(r"^<\d{1,3}>1 ")
_UTC_GENS = ("time.utc", "time.iso")
_EPOCH_UNITS = {"time.epoch_s": "s", "time.epoch_ms": "ms", "time.epoch_ns": "ns"}


class EpochFmt:
    """An epoch number in seconds, milliseconds or nanoseconds (`time.epoch_*`)."""

    has_date = has_time = True

    def __init__(self, gen: str) -> None:
        self.unit = _EPOCH_UNITS[gen]

    def parse(self, text: str) -> Parsed | None:
        if not (text.isascii() and text.isdigit()):
            return None
        number = int(text)
        spare = ""
        if self.unit == "s":
            micros = number * 1_000_000
        elif self.unit == "ms":
            micros = number * 1000
        else:
            micros, rest = divmod(number, 1000)
            spare = f"{rest:03d}"  # nanoseconds past the microsecond stay as they were
        try:
            return Parsed(_EPOCH + timedelta(microseconds=micros), timedelta(0), "", 0, spare)
        except OverflowError:
            return None

    def render(self, parsed: Parsed, wall: datetime) -> str:
        micros = (wall - _EPOCH) // _MICRO
        if self.unit == "s":
            return str(micros // 1_000_000)
        if self.unit == "ms":
            return str(micros // 1000)
        return str(micros * 1000 + int(parsed.spare or 0))


Reader = TimeFmt | EpochFmt


@dataclass(frozen=True)
class TimeField:
    """A place in the line that holds a time and how to read it (`reader` None: unsupported)."""

    name: str  # the profile field, or the path of a value nested inside one
    locator: str  # the key the body locator knows it by
    gen: str
    reader: Reader | None
    group: tuple[object, ...] | None  # partial fields of one kind that belong together


_ALIAS = re.compile(r"^\{([^{}]+)\}$")


def _reader(spec: ValueSpec) -> tuple[Reader | None, tuple[object, ...] | None]:
    """The reader of a `time.*` generator spec, and the key partial fields are grouped by."""
    if spec.gen in _EPOCH_UNITS:
        return EpochFmt(spec.gen), None
    try:
        reader = fmt_for(spec)
    except UnsupportedFormat:
        return None, None
    group = None
    if reader is not None and reader.has_date != reader.has_time:
        group = (spec.gen, spec.args.get("offset_s", 0), spec.args.get("jitter_s", 0))
    return reader, group


def time_fields(profile: Profile, eventchannel: bool = False) -> list[TimeField]:
    """Where the profile puts times, in field order (internal fields never reach the line).

    Besides fields with a `time.*` generator these are fields that repeat one (`from: event.x`
    or a template that is just `{x}`), also nested inside a `list` or `object` value.
    """
    known: dict[str, ValueSpec] = {
        f.name: f for f in profile.fields if f.gen is not None and f.gen.startswith("time.")
    }

    def source(spec: ValueSpec) -> ValueSpec | None:
        if spec.map is not None or spec.split is not None:
            return None
        if spec.gen is not None and spec.gen.startswith("time."):
            return spec
        ref = spec.from_.removeprefix("event.") if spec.from_ else None
        if ref is None and spec.template and (found := _ALIAS.match(spec.template)):
            ref = found[1]
        return known.get(ref) if ref else None

    def walk(path: str, spec: ValueSpec) -> Iterator[tuple[str, ValueSpec]]:
        if (origin := source(spec)) is not None:
            yield path, origin
        for child in spec.list_ or []:
            yield from walk(f"{path}[]", child)
        for key, child in (spec.object_ or {}).items():
            yield from walk(f"{path}.{key}", child)

    out: list[TimeField] = []
    for spec in profile.fields:
        if spec.internal:
            continue
        for path, origin in walk(spec.name, spec):
            reader, group = _reader(origin)
            locator = key_of(path) if eventchannel and path == spec.name else path
            out.append(TimeField(path, locator, origin.gen or "", reader, group))
    return out


class Located(NamedTuple):
    fields: dict[str, list[Span]]  # time field locator -> value spans in the body text
    message: Span | None  # the Wazuh EventChannel `message` text, which repeats event data


class _Locator:
    """Where the time fields sit in the body text of one format."""

    def __init__(self, profile: Profile, fmt: Format, names: set[str]) -> None:
        self.body = fmt.body
        self.names = names  # locators
        self.columns = [f.name for f in profile.fields if not f.internal]
        self.eventchannel = (
            isinstance(fmt.body, JsonBody) and fmt.body.style == "wazuh_eventchannel"
        )

    def locate(self, text: str) -> Located:
        body = self.body
        if isinstance(body, KvBody | CefBody | LeefBody | TextBody):
            spans: list[Span] = []
            if isinstance(body, KvBody):
                pairs = parse_kv(text, body, spans)
            elif isinstance(body, CefBody):
                pairs = parse_cef(text, body, spans)
            elif isinstance(body, TextBody):
                pairs = parse_text(text, body, spans)[1]
            else:
                pairs = parse_leef(text, body, spans)
            found: dict[str, list[Span]] = {}
            for pair, span in zip(pairs, spans, strict=True):
                if pair.key in self.names and pair.key not in found:
                    found[pair.key] = [span]
            return Located(found, None)
        if isinstance(body, CsvBody):
            spans = []
            parse_csv(text, body, spans)
            return Located(
                {n: [s] for n, s in zip(self.columns, spans, strict=False) if n in self.names},
                None,
            )
        if isinstance(body, JsonBody):
            leaves = scan_json(text)
            message = leaves.get("win.system.message", [None])[0] if self.eventchannel else None
            return Located({n: leaves[n] for n in self.names if n in leaves}, message)
        assert isinstance(body, XmlBody)
        found = {}
        for name in self.names:
            span = _xml_span(text, name)
            if span is not None:
                found[name] = [span]
        return Located(found, None)


def _xml_span(text: str, name: str) -> Span | None:
    """The value of a Windows event field: an attribute or element of System, or a Data item."""
    if name.startswith(SYSTEM_PREFIX):
        element, _, attribute = name[len(SYSTEM_PREFIX) :].partition(".")
        tag = re.escape(element)
        if attribute:
            pattern = rf"<{tag}\b[^>]*?\s{re.escape(attribute)}\s*=\s*(['\"])(.*?)\1"
        else:
            pattern = rf"<{tag}(?:\s[^>]*)?>(.*?)</{tag}>"
    else:
        pattern = rf"<Data\s+Name\s*=\s*(['\"]){re.escape(data_name(name))}\1\s*>(.*?)</Data>"
    match = re.search(pattern, text, re.DOTALL)
    return match.span(match.lastindex or 0) if match else None


@dataclass
class Piece:
    """One located time value."""

    field: TimeField
    start: int  # span in the whole line
    end: int
    text: str
    parsed: Parsed


@dataclass
class Unit:
    """One moment in a line: a piece, or the partial pieces that make it up together."""

    pieces: list[Piece]

    @property
    def wall(self) -> datetime:
        first = self.pieces[0]
        if first.field.group is None:
            return first.parsed.wall
        dates = [p for p in self.pieces if p.field.reader and p.field.reader.has_date]
        times = [p for p in self.pieces if p.field.reader and p.field.reader.has_time]
        if dates and times:
            return combine(dates[0].parsed, times[0].parsed)
        return first.parsed.wall

    @property
    def offset(self) -> timedelta | None:
        return self.pieces[0].parsed.offset


@dataclass
class Header:
    """The timestamp of an RFC 3164 or RFC 5424 envelope."""

    start: int
    end: int
    offset: timedelta | None
    render: Callable[[datetime], str]
    wall: datetime


@dataclass
class LineTimes:
    units: list[Unit]
    header: Header | None
    message: Span | None
    local_offset: timedelta | None  # the device's zone, when the line states it

    @property
    def anchor(self) -> Unit:
        return self.units[0]


class _Unreadable(Exception):
    """A time in the line cannot be read."""


class Retimer:
    """Locates and shifts the time values of lines in one representation of a profile."""

    def __init__(self, profile: Profile, representation: str | None = None) -> None:
        self.profile = profile
        self.format = _format_of(profile, representation)
        if self.format.body.type not in ("kv", "csv", "json", "xml", "cef", "leef", "text"):
            raise InputError(f"body type '{self.format.body.type}' is not supported by replay")
        eventchannel = isinstance(self.format.body, JsonBody) and (
            self.format.body.style == "wazuh_eventchannel"
        )
        self.fields = time_fields(profile, eventchannel)
        self._locator = _Locator(profile, self.format, {f.locator for f in self.fields})
        self._device_zone = self.format.envelope.timezone == "device"

    def analyze(self, line: str) -> LineTimes | None:
        """The time values of `line`, or None when it cannot be retimed."""
        found = envelope.split(line)
        base = len(line) - len(found.body)
        try:
            located = self._locator.locate(found.body)
            pieces = self._pieces(found.body, base, located)
            if not pieces:
                return None
            units = _units(pieces)
            header = _header(line, found.type, units)
        except (*LineError, _Unreadable):
            return None
        local = next(
            (
                p.parsed.offset
                for p in pieces
                if p.field.gen in ("time.iso_local", "time.local") and p.parsed.offset is not None
            ),
            None,
        )
        if local is None and header is not None and self._device_zone:
            local = header.offset
        if local is None:
            local = _zone_from_epoch(units)
        return LineTimes(units, header, located.message, local)

    def _pieces(self, body: str, base: int, located: Located) -> list[Piece]:
        pieces: list[Piece] = []
        seen: set[Span] = set()
        for item in self.fields:
            for span in located.fields.get(item.locator, []):
                if span in seen:
                    continue
                text = body[span[0] : span[1]]
                if not text:
                    continue  # an empty optional value
                parsed = item.reader.parse(text) if item.reader else None
                if parsed is None:
                    if any(o is not item and o.locator == item.locator for o in self.fields):
                        continue  # another spec of the same path may read it
                    raise _Unreadable(item.name)
                if item.gen in _UTC_GENS and parsed.offset is None:
                    parsed = replace(parsed, offset=timedelta(0))  # UTC, whatever the pattern says
                seen.add(span)
                pieces.append(Piece(item, base + span[0], base + span[1], text, parsed))
        return pieces

    def render(self, line: str, times: LineTimes, delta: timedelta) -> str:
        """`line` with every located time value moved by `delta`; all other text is kept."""
        edits: dict[Span, str] = {}
        for unit in times.units:
            moved = unit.wall + delta
            for piece in unit.pieces:
                assert piece.field.reader is not None
                text = piece.field.reader.render(piece.parsed, moved)
                edits[(piece.start, piece.end)] = text
                if times.message and not piece.field.name.startswith(SYSTEM_PREFIX):
                    first, last = times.message  # the message repeats the event data values
                    for hit in re.finditer(re.escape(piece.text), line[first:last]):
                        edits[(first + hit.start(), first + hit.end())] = text
        if times.header is not None:
            edits[(times.header.start, times.header.end)] = times.header.render(
                times.header.wall + delta
            )
        out = line
        for (start, end), text in sorted(edits.items(), reverse=True):
            out = out[:start] + text + out[end:]
        return out


def _format_of(profile: Profile, representation: str | None) -> Format:
    if representation is None or representation == profile.format.name:
        return profile.format
    for fmt in profile.representations:
        if fmt.name == representation:
            return fmt
    raise InputError(
        f"unknown representation '{representation}'; "
        f"available: {', '.join(profile.representation_names)}"
    )


def detect_representation(profile: Profile, line: str) -> str:
    """The first representation whose body parser reads `line` (the primary one if none does)."""
    names = [f.name for f in profile.fields]
    for name in profile.representation_names:
        try:
            parse_line(line, _format_of(profile, name).body, names)  # type: ignore[arg-type]
        except LineError:
            continue
        return name
    return profile.format.name


def _units(pieces: list[Piece]) -> list[Unit]:
    units: list[Unit] = []
    groups: dict[tuple[object, ...], Unit] = {}
    for piece in pieces:
        key = piece.field.group
        if key is None:
            units.append(Unit([piece]))
            continue
        unit = groups.get(key)
        if unit is None:
            unit = groups[key] = Unit([])
            units.append(unit)
        unit.pieces.append(piece)
    return units


def _header(line: str, kind: str, units: list[Unit]) -> Header | None:
    if kind == "rfc5424":
        fields = envelope.rfc5424_header(line)
        match = _PRI_5424.match(line)
        if fields is None or match is None or fields["timestamp"] == "-":
            return None
        text = fields["timestamp"]
        read = parse_iso(text)
        if read is None:
            raise _Unreadable(text)
        reader, parsed = read
        return Header(
            match.end(),
            match.end() + len(text),
            parsed.offset,
            lambda wall: reader.render(parsed, wall),
            parsed.wall,
        )
    if kind != "rfc3164":
        return None
    match = _HEADER_3164.match(line)
    if match is None:
        raise _Unreadable("rfc3164")
    # no year in the header: the one that puts it closest to a time of the line's body
    reference = next((u.wall for u in units if _has_date(u)), None)
    if reference is None:
        raise _Unreadable("rfc3164 year")
    month = _MONTHS.index(match[2]) + 1
    day_text = match[3]
    candidates: list[datetime] = []
    for year in (reference.year - 1, reference.year, reference.year + 1):
        try:
            candidates.append(
                datetime(year, month, int(day_text), int(match[4]), int(match[5]), int(match[6]))
            )
        except ValueError:
            continue
    if not candidates:
        raise _Unreadable("rfc3164 date")
    wall = min(candidates, key=lambda c: abs(c - reference))
    if day_text.startswith("0"):
        pad = "{:02d}"
    elif len(day_text) == 1:
        pad = "{}"
    else:
        pad = "{:2d}"

    def render(moved: datetime) -> str:
        return (
            f"{_MONTHS[moved.month - 1]} {pad.format(moved.day)} "
            f"{moved.hour:02d}:{moved.minute:02d}:{moved.second:02d}"
        )

    return Header(match.start(1), match.end(1), None, render, wall)


def _zone_from_epoch(units: list[Unit]) -> timedelta | None:
    """The device zone read off a line that has both a zoneless time and an epoch (FortiGate).

    The difference between the two is the zone, when it is a plausible offset (a multiple of
    15 minutes, at most 14 hours; a second or so of slack is allowed).
    """
    first = units[0]
    epoch = next((u for u in units if isinstance(u.pieces[0].field.reader, EpochFmt)), None)
    if first.offset is not None or epoch is None:
        return None
    seconds = (first.wall - epoch.wall).total_seconds()
    offset = round(seconds / 900) * 900
    if abs(offset) > 14 * 3600 or abs(seconds - offset) > 90:
        return None
    return timedelta(seconds=offset)


def _has_date(unit: Unit) -> bool:
    return any(p.field.reader is not None and p.field.reader.has_date for p in unit.pieces)
