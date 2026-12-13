"""Load the reference lines of a profile: its sample files, filtered by `provenance.select`."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from synthlog.errors import InputError
from synthlog.models.validation import SampleUse
from synthlog.profiles.schema import (
    CefBody,
    CsvBody,
    JsonBody,
    KvBody,
    LeefBody,
    Profile,
    TextBody,
    XmlBody,
)
from synthlog.render.formats.kv import to_text
from synthlog.samples import refs
from synthlog.validate.parsers import envelope
from synthlog.validate.parsers.cef import CefParseError, parse_cef
from synthlog.validate.parsers.csv import CsvParseError, parse_csv
from synthlog.validate.parsers.json import JsonParseError, parse_json
from synthlog.validate.parsers.kv import KvPair, KvParseError, parse_kv
from synthlog.validate.parsers.leef import LeefParseError, parse_leef
from synthlog.validate.parsers.text import TextParseError, parse_text
from synthlog.validate.parsers.winlogbeat import (
    WinlogbeatError,
    looks_like_document,
    parse_document,
)
from synthlog.validate.parsers.xml import XmlParseError, parse_xml

LineError = (
    KvParseError,
    CsvParseError,
    JsonParseError,
    XmlParseError,
    CefParseError,
    LeefParseError,
    TextParseError,
)  # what parse_line raises
Body = KvBody | CsvBody | JsonBody | XmlBody | CefBody | LeefBody | TextBody


@dataclass(frozen=True)
class ParsedLine:
    envelope: str
    pairs: list[KvPair]  # CSV cells are named after the profile's fields, by position
    columns: int | None = None  # CSV only: number of cells
    ordered: bool = True  # False: the order of the pairs is not the order in the sample (xml)
    event_type: str | None = None  # text only: the event type whose template reads the line


def column_names(profile: Profile) -> list[str]:
    """CSV column names by position: the rendered fields, so internal ones are left out."""
    return [f.name for f in profile.fields if not f.internal]


def parse_line(line: str, body: Body, names: list[str] | None = None) -> ParsedLine:
    """Split off the envelope and parse the body; raises KvParseError, CsvParseError or
    JsonParseError, XmlParseError, CefParseError, LeefParseError or TextParseError.

    For a CSV body, `names` are the column names in order; cells past the end are `colNN`.
    """
    found = envelope.split(line)
    if isinstance(body, XmlBody):
        return ParsedLine(found.type, parse_xml(found.body))
    if isinstance(body, JsonBody):
        return ParsedLine(found.type, parse_json(found.body))
    if isinstance(body, CefBody):
        return ParsedLine(found.type, parse_cef(found.body, body))
    if isinstance(body, LeefBody):
        return ParsedLine(found.type, parse_leef(found.body, body))
    if isinstance(body, TextBody):
        event_type, text_pairs = parse_text(found.body, body)
        return ParsedLine(found.type, text_pairs, event_type=event_type)
    if isinstance(body, CsvBody):
        cells = parse_csv(found.body, body)
        known = names or []
        pairs = [
            KvPair(known[i] if i < len(known) else f"col{i + 1:02d}", c.value, c.quoted)
            for i, c in enumerate(cells)
        ]
        return ParsedLine(found.type, pairs, columns=len(cells))
    return ParsedLine(found.type, parse_kv(found.body, body))


@dataclass
class Reference:
    uses: list[SampleUse] = field(default_factory=list)
    lines: list[ParsedLine] = field(default_factory=list)  # selected lines only
    raw: list[str] = field(default_factory=list)  # the same lines as written in the sample
    warnings: list[str] = field(default_factory=list)


def _matches(parsed: ParsedLine, select: dict[str, str]) -> bool:
    first: dict[str, str] = {}
    for pair in parsed.pairs:
        first.setdefault(pair.key, pair.value)
    return all(first.get(key) == value for key, value in select.items())


Entry = tuple[str, str, ParsedLine | str]  # (position, raw text, parsed line or error message)


def _entries(text: str, body: Body, names: list[str]) -> Iterator[Entry]:
    """Every reference entry: a line, or one event of a Winlogbeat JSON document (xml bodies)."""
    if isinstance(body, XmlBody) and looks_like_document(text):
        for number, event in enumerate(parse_document(text), start=1):
            if isinstance(event, WinlogbeatError):
                yield f"event {number}", "", str(event)
            else:
                parsed = ParsedLine("none", event.pairs, ordered=event.ordered)
                yield f"event {number}", event.raw, parsed
        return
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        try:
            yield f"line {number}", line, parse_line(line, body, names)
        except LineError as exc:
            yield f"line {number}", line, str(exc)


def load_reference(
    profile: Profile, body: Body, samples_dir: Path, samples: list[str] | None = None
) -> Reference:
    """Resolve every sample ref, parse its lines and keep those matching `select`.

    `samples` are the refs of one representation; default: `provenance.samples`.
    """
    select = {key: to_text(value) for key, value in profile.provenance.select.items()}
    result = Reference()
    names = column_names(profile)
    for ref in samples or profile.provenance.samples:
        path = refs.resolve(ref, samples_dir)  # InputError carries the fetch hint
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise InputError(f"cannot read sample {path}: {exc}", path=str(path)) from exc
        total = selected = 0
        bad: list[str] = []
        for number, raw, parsed in _entries(text, body, names):
            total += 1
            if isinstance(parsed, str):
                bad.append(f"{number}: {parsed}")
            elif _matches(parsed, select):
                selected += 1
                result.lines.append(parsed)
                result.raw.append(raw)
        if bad:
            result.warnings.append(f"{ref}: {len(bad)} line(s) could not be parsed, e.g. {bad[0]}")
        result.uses.append(SampleUse(ref=ref, lines=total, selected=selected, unparsed=len(bad)))
    return result
