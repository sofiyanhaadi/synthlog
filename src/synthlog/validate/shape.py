"""Shape check: do rendered lines look like the profile's real sample lines?"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from synthlog.errors import InputError, ValidationFailed
from synthlog.models.validation import ShapeIssue, SyntheticPool, ValidateResult
from synthlog.pipeline.fire import render_lines
from synthlog.profiles.schema import Format, Profile, synthetic_entries
from synthlog.render.formats.wazuh_eventchannel import key_of
from synthlog.validate.parsers.xml import pair_key
from synthlog.validate.references import (
    LineError,
    ParsedLine,
    Reference,
    column_names,
    load_reference,
    parse_line,
)

DEFAULT_EVENTS = 200
SEED = 1
START = datetime(2026, 1, 1, tzinfo=UTC)

_INT = re.compile(r"^[+-]?\d+$")
_FLOAT = re.compile(r"^[+-]?\d+\.\d+$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TIME = re.compile(r"^\d{2}:\d{2}:\d{2}$")
_DATETIME_SLASH = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}$")
_DATETIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$")
_HEX = re.compile(r"^(0[xX][0-9a-fA-F]+|[0-9a-fA-F]{8,})$")
_EXAMPLE_MAX = 80
_IP = ("ipv4", "ipv6")


def classify(value: str) -> str:
    """Shape of a value: empty, int, float, date, time, datetime_slash, datetime_iso, ipv4, ipv6,
    hex or string."""
    if value == "":
        return "empty"
    if _INT.match(value):
        return "int"
    if _FLOAT.match(value):
        return "float"
    if _DATE.match(value):
        return "date"
    if _TIME.match(value):
        return "time"
    if _DATETIME_SLASH.match(value):
        return "datetime_slash"
    if _DATETIME.match(value):
        return "datetime_iso"
    try:
        ipaddress.IPv4Address(value)
        return "ipv4"
    except ValueError:
        pass
    if ":" in value:
        try:
            ipaddress.IPv6Address(value)
            return "ipv6"
        except ValueError:
            pass
    if _HEX.match(value):
        return "hex"
    return "string"


Shape = tuple[str, bool]  # (shape, quoted)


def _show(key: str, value: str, quoted: bool) -> str:
    text = f'{key}="{value}"' if quoted else f"{key}={value}"
    shape = classify(value)
    text = f"{text}  [{shape}, {'quoted' if quoted else 'bare'}]"
    return text if len(text) <= _EXAMPLE_MAX else text[: _EXAMPLE_MAX - 3] + "..."


def _label(shape: Shape) -> str:
    return f"{shape[0]}/{'quoted' if shape[1] else 'bare'}"


class _Sink(Protocol):
    def add(
        self,
        kind: str,
        key: str,
        message: str,
        rendered: str | None = None,
        sample: str | None = None,
    ) -> None: ...


class _Issues:
    """Issues deduplicated by (kind, key), with a count and one example of each side."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], ShapeIssue] = {}

    def add(
        self,
        kind: str,
        key: str,
        message: str,
        rendered: str | None = None,
        sample: str | None = None,
    ) -> None:
        found = self._items.get((kind, key))
        if found is None:
            self._items[(kind, key)] = ShapeIssue(
                kind=kind,
                key=key,
                message=message,
                count=1,
                rendered_example=rendered,
                sample_example=sample,
            )
        else:
            found.count += 1

    def all(self) -> list[ShapeIssue]:
        return list(self._items.values())


class _Model:
    """What the selected sample lines say a line looks like."""

    def __init__(
        self,
        lines: list[ParsedLine],
        nested_order: bool = True,
        check_order: bool = True,
        any_ip: bool = False,
    ) -> None:
        """`nested_order` False leaves array element keys (`a[].b`) out of the key order check:
        their first positions depend on which element has which key, not on the format.
        `check_order` False skips the key order check (the samples do not keep the order);
        `any_ip` makes an IPv4 and an IPv6 address the same shape."""
        self.any_ip = any_ip
        self.envelopes = {line.envelope for line in lines if line.envelope != "none"}
        key_sets = [{p.key for p in line.pairs} for line in lines]
        self.keys: set[str] = set().union(*key_sets)
        self.common: set[str] = set.intersection(*key_sets)
        self.shapes: dict[str, set[Shape]] = defaultdict(set)
        self.occurrences: dict[str, int] = defaultdict(int)
        self.examples: dict[tuple[str, Shape], str] = {}
        before: set[tuple[str, str]] = set()
        for line in lines:
            order: list[str] = []
            for pair in line.pairs:
                shape = (classify(pair.value), pair.quoted)
                self.shapes[pair.key].add(shape)
                self.occurrences[pair.key] += 1
                self.examples.setdefault((pair.key, shape), _show(*pair))
                if pair.key not in order and (nested_order or "[]" not in pair.key):
                    order.append(pair.key)
            for i, a in enumerate(order):
                for b in order[i + 1 :]:
                    before.add((a, b))
        self.before = {(a, b) for a, b in before if (b, a) not in before} if check_order else set()

    def accepts(self, key: str, shape: Shape) -> bool:
        seen = self.shapes[key]
        if shape in seen:
            return True
        if self.any_ip and shape[0] in _IP and any(s[0] in _IP and s[1] == shape[1] for s in seen):
            return True
        lone = self.occurrences[key] == 1 and {s[0] for s in seen} == {"string"}
        return lone and any(shape[1] == s[1] for s in seen)  # one string sample says little

    def sample_example(self, key: str) -> str | None:
        for (name, _shape), text in self.examples.items():
            if name == key:
                return text
        return None


class _Scoped:
    """Issues of one event ID or event type: the key and the message say which."""

    def __init__(self, issues: _Issues, scope: str) -> None:
        self._issues, self._scope = issues, scope

    def add(
        self,
        kind: str,
        key: str,
        message: str,
        rendered: str | None = None,
        sample: str | None = None,
    ) -> None:
        scoped = f"{self._scope}:{key}"
        self._issues.add(kind, scoped, f"event {self._scope}: {message}", rendered, sample)


EVENT_ID_KEYS = ("System.EventID", "win.system.eventID")  # xml, wazuh_eventchannel


def event_id(line: ParsedLine) -> str:
    """The event ID of a parsed Windows event line ('' for any other line)."""
    return next((p.value for p in line.pairs if p.key in EVENT_ID_KEYS), "")


class _XmlModels:
    """Windows event reference lines grouped by event ID: each ID has its own EventData."""

    def __init__(self, lines: list[ParsedLine]) -> None:
        groups: dict[str, list[ParsedLine]] = defaultdict(list)
        for line in lines:
            groups[event_id(line)].append(line)
        self.by_id = {
            eid: _Model(group, check_order=all(x.ordered for x in group), any_ip=True)
            for eid, group in sorted(groups.items())
        }
        self.lines = {eid: len(group) for eid, group in sorted(groups.items())}

    def describe(self) -> str:
        return ", ".join(f"{i} ({n} event(s))" for i, n in self.lines.items())


def _check_xml_line(
    rendered: ParsedLine, models: _XmlModels, optional: set[str], issues: _Issues
) -> None:
    found_id = event_id(rendered)
    model = models.by_id.get(found_id)
    if model is None:
        issues.add(
            "event_id",
            found_id or "-",
            f"event ID '{found_id}' has no sample, samples have {models.describe()}",
            rendered=f"EventID={found_id}",
            sample=models.describe(),
        )
        return
    _check_line(rendered, model, optional, _Scoped(issues, found_id))


def _filled(line: ParsedLine, optional: set[str]) -> ParsedLine:
    """A free-text line without its empty optional fields: they are not in the line."""
    return replace(line, pairs=[p for p in line.pairs if p.value or p.key not in optional])


class _TextModels:
    """Free-text reference lines grouped by the event type whose template reads them."""

    def __init__(self, lines: list[ParsedLine]) -> None:
        groups: dict[str, list[ParsedLine]] = defaultdict(list)
        for line in lines:
            groups[line.event_type or ""].append(line)
        self.by_type = {name: _Model(group) for name, group in sorted(groups.items())}
        self.lines = {name: len(group) for name, group in sorted(groups.items())}

    def describe(self) -> str:
        return ", ".join(f"{n} ({count} line(s))" for n, count in self.lines.items())


def _check_text_line(
    rendered: ParsedLine, models: _TextModels, optional: set[str], issues: _Issues
) -> None:
    name = rendered.event_type or ""
    model = models.by_type.get(name)
    if model is None:
        issues.add(
            "event_type",
            name,
            f"no sample line has the message of event type '{name}' (its template, with the "
            f"constants it sets); samples have {models.describe()}",
            rendered=name,
            sample=models.describe(),
        )
        return
    _check_line(rendered, model, optional, _Scoped(issues, name))


def _check_envelope(envelope: str, expected: set[str], issues: _Sink) -> None:
    if expected and envelope not in expected:
        issues.add(
            "envelope",
            "envelope",
            f"rendered envelope is '{envelope}', samples use " + ", ".join(sorted(expected)),
            rendered=envelope,
            sample=", ".join(sorted(expected)),
        )


def _check_value(key: str, value: str, quoted: bool, model: _Model, issues: _Sink) -> None:
    shape = (classify(value), quoted)
    if not model.accepts(key, shape):
        seen = ", ".join(sorted(_label(s) for s in model.shapes[key]))
        issues.add(
            "value_shape",
            key,
            f"'{key}' rendered as {_label(shape)}, samples have {seen}",
            rendered=_show(key, value, quoted),
            sample=model.sample_example(key),
        )


def _check_line(rendered: ParsedLine, model: _Model, optional: set[str], issues: _Sink) -> None:
    _check_envelope(rendered.envelope, model.envelopes, issues)
    first: dict[str, int] = {}
    for position, pair in enumerate(rendered.pairs):
        first.setdefault(pair.key, position)
    for pair in rendered.pairs:
        if pair.key not in model.keys:
            issues.add(
                "unknown_key",
                pair.key,
                f"'{pair.key}' never appears in the selected samples",
                rendered=_show(*pair),
            )
            continue
        _check_value(pair.key, pair.value, pair.quoted, model, issues)
    for key in sorted(model.common - optional - first.keys()):
        issues.add(
            "missing_key",
            key,
            f"'{key}' is in every selected sample line but missing from the rendered line",
            sample=model.sample_example(key),
        )
    for a, b in sorted(model.before):
        if a in first and b in first and first[b] < first[a]:
            issues.add(
                "order",
                f"{a},{b}",
                f"'{b}' comes before '{a}'; samples always put '{a}' first",
                rendered=f"{b} at {first[b] + 1}, {a} at {first[a] + 1}",
                sample=f"{a} before {b}",
            )


class _CsvModels:
    """CSV reference lines grouped by column count: a column's meaning depends on the version,
    so a rendered line is only compared with sample lines that have the same number of columns.
    """

    def __init__(self, lines: list[ParsedLine]) -> None:
        self.envelopes = {line.envelope for line in lines if line.envelope != "none"}
        groups: dict[int, list[ParsedLine]] = defaultdict(list)
        for line in lines:
            groups[line.columns or 0].append(line)
        self.by_count = {count: _Model(group) for count, group in sorted(groups.items())}
        self.lines = {count: len(group) for count, group in sorted(groups.items())}

    def describe(self) -> str:
        return ", ".join(f"{n} ({self.lines[n]} line(s))" for n in self.by_count)


def _check_csv_line(rendered: ParsedLine, models: _CsvModels, issues: _Issues) -> None:
    _check_envelope(rendered.envelope, models.envelopes, issues)
    count = rendered.columns or 0
    model = models.by_count.get(count)
    if model is None:
        issues.add(
            "column_count",
            "columns",
            f"rendered line has {count} columns, samples have {models.describe()}",
            rendered=f"{count} columns",
            sample=models.describe(),
        )
        return
    for pair in rendered.pairs:
        quoted = pair.quoted
        if quoted and _csv_must_quote(pair.value):
            # CSV quotes a value that holds a comma, a quote, a line break or edge spaces no
            # matter how the column is usually written, so quoting alone is not a shape change
            # here: compare as the column's usual quoting.
            label = classify(pair.value)
            if not model.accepts(pair.key, (label, True)):
                quoted = False
        _check_value(pair.key, pair.value, quoted, model, issues)


def _csv_must_quote(value: str) -> bool:
    """True when CSV has to quote `value` (comma, quote, line break, or edge whitespace)."""
    return any(c in value for c in ',"\r\n') or value != value.strip()


def _check_utc(rendered: ParsedLine, issues: _Issues) -> None:
    """JSON and XML timestamps are ISO 8601 in UTC: a timestamp string must end in `Z`."""
    for pair in rendered.pairs:
        if pair.quoted and classify(pair.value) == "datetime_iso" and not pair.value.endswith("Z"):
            issues.add(
                "timestamp",
                pair.key,
                f"'{pair.key}' is an ISO 8601 time that is not UTC (no trailing Z)",
                rendered=_show(*pair),
            )


def resolve_format(profile: Profile, representation: str | None) -> tuple[str, Format]:
    """Name and format of the requested representation (default: the main format)."""
    rep = representation or profile.format.name
    if rep not in profile.representation_names:
        raise InputError(
            f"unknown representation '{rep}'; available: {', '.join(profile.representation_names)}"
        )
    if rep == profile.format.name:
        return rep, profile.format
    return rep, next(f for f in profile.representations if f.name == rep)


_SHOWN_ENTRIES = 5


def _synthetic_warning(found: SyntheticPool) -> str:
    n = len(found.entries)
    shown = ", ".join(found.entries[:_SHOWN_ENTRIES]) + (", ..." if n > _SHOWN_ENTRIES else "")
    noun = "entry" if n == 1 else "entries"
    return (
        f"{n} synthetic {noun} in pool {found.pool} ({shown}): SIEM rules that match the real "
        "vendor signature will not fire on them"
    )


def check_shape(
    profile: Profile,
    path: str,
    samples_dir: Path,
    *,
    representation: str | None = None,
    events: int = DEFAULT_EVENTS,
    edge_rate: float = 0.0,
) -> ValidateResult:
    """Render `events` lines and compare them with the profile's selected sample lines.

    `edge_rate` is the share of rendered events that carry an edge-case value.

    Raises ValidationFailed (with the full result as `data`) when the check does not pass.
    """
    if events < 1:
        raise InputError("--events must be at least 1")
    rep, fmt = resolve_format(profile, representation)
    body = fmt.body
    reference = load_reference(profile, body, samples_dir, fmt.samples or None)
    if not reference.lines:
        _fail_no_lines(profile, path, rep, events, reference)
    lines = render_lines(
        profile,
        seed=SEED,
        start=START,
        interval=1.0,
        count=events,
        representation=rep,
        edge_rate=edge_rate,
    )
    names = column_names(profile)
    windows = body.type == "xml" or (body.type == "json" and body.style == "wazuh_eventchannel")
    csv_models = _CsvModels(reference.lines) if body.type == "csv" else None
    xml_models = _XmlModels(reference.lines) if windows else None
    optional = {f.name for f in profile.fields if f.optional}
    text_models = (
        _TextModels([_filled(line, optional) for line in reference.lines])
        if body.type == "text"
        else None
    )
    model = (
        None
        if csv_models or xml_models or text_models
        else _Model(reference.lines, nested_order=body.type != "json")
    )
    if body.type == "xml":  # profile field names, as the keys the parsed XML has
        optional = {pair_key(name) for name in optional}
    elif windows:  # ... or the keys of the parsed wazuh_eventchannel JSON
        optional = {key_of(name) for name in optional}
    if body.type == "json" and model is not None:  # an optional field covers the keys under it
        optional |= {
            key
            for key in model.keys
            if any(key.startswith((f"{name}.", f"{name}[]")) for name in optional)
        }
    issues = _Issues()
    for line in lines:
        try:
            rendered = parse_line(line, body, names)
        except LineError as exc:
            issues.add(
                "parse", "line", f"rendered line cannot be parsed: {exc}", rendered=line[:80]
            )
            continue
        if csv_models is not None:
            _check_csv_line(rendered, csv_models, issues)
        elif xml_models is not None:
            _check_xml_line(rendered, xml_models, optional, issues)
            _check_utc(rendered, issues)
        elif text_models is not None:
            _check_text_line(_filled(rendered, optional), text_models, optional, issues)
        else:
            assert model is not None
            _check_line(rendered, model, optional, issues)
            if body.type == "json":
                _check_utc(rendered, issues)
    found = issues.all()
    synthetic = [
        SyntheticPool(pool=k, entries=v) for k, v in synthetic_entries(profile.pools).items()
    ]
    result = ValidateResult(
        profile=profile.id,
        path=path,
        representation=rep,
        samples=reference.uses,
        events=events,
        passed=not found,
        issues=found,
        warnings=[*reference.warnings, *(_synthetic_warning(s) for s in synthetic)],
        synthetic=synthetic,
    )
    if found:
        first = found[0]
        raise ValidationFailed(
            f"shape check failed: {len(found)} issue(s), first: {first.kind} {first.key}: "
            f"{first.message}",
            data=result.model_dump(mode="json"),
        )
    return result


def _fail_no_lines(
    profile: Profile, path: str, rep: str, events: int, reference: Reference
) -> None:
    select = profile.provenance.select
    wanted = ", ".join(f"{k}={v}" for k, v in select.items())
    message = (
        f"no sample line matches select ({wanted})"
        if select
        else "no parsable line in the referenced samples"
    )
    result = ValidateResult(
        profile=profile.id,
        path=path,
        representation=rep,
        samples=reference.uses,
        events=events,
        passed=False,
        warnings=reference.warnings,
    )
    raise ValidationFailed(
        message,
        path="provenance.select" if select else "provenance.samples",
        data=result.model_dump(mode="json"),
    )
