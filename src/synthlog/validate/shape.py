"""Shape check: do rendered lines look like the profile's real sample lines?"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from synthlog.errors import InputError, ValidationFailed
from synthlog.models.validation import ShapeIssue, ValidateResult
from synthlog.pipeline.fire import render_lines
from synthlog.profiles.schema import Format, Profile
from synthlog.validate.parsers.kv import KvParseError
from synthlog.validate.references import ParsedLine, Reference, load_reference, parse_line

DEFAULT_EVENTS = 200
SEED = 1
START = datetime(2026, 1, 1, tzinfo=UTC)

_INT = re.compile(r"^[+-]?\d+$")
_FLOAT = re.compile(r"^[+-]?\d+\.\d+$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TIME = re.compile(r"^\d{2}:\d{2}:\d{2}$")
_DATETIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$")
_HEX = re.compile(r"^(0[xX][0-9a-fA-F]+|[0-9a-fA-F]{8,})$")
_EXAMPLE_MAX = 80


def classify(value: str) -> str:
    """Shape of a value: int, float, ipv4, ipv6, date, time, datetime_iso, hex, empty or string."""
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

    def __init__(self, lines: list[ParsedLine]) -> None:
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
                if pair.key not in order:
                    order.append(pair.key)
            for i, a in enumerate(order):
                for b in order[i + 1 :]:
                    before.add((a, b))
        self.before = {(a, b) for a, b in before if (b, a) not in before}

    def accepts(self, key: str, shape: Shape) -> bool:
        seen = self.shapes[key]
        if shape in seen:
            return True
        lone = self.occurrences[key] == 1 and {s[0] for s in seen} == {"string"}
        return lone and any(shape[1] == s[1] for s in seen)  # one string sample says little

    def sample_example(self, key: str) -> str | None:
        for (name, _shape), text in self.examples.items():
            if name == key:
                return text
        return None


def _check_line(rendered: ParsedLine, model: _Model, optional: set[str], issues: _Issues) -> None:
    if model.envelopes and rendered.envelope not in model.envelopes:
        issues.add(
            "envelope",
            "envelope",
            f"rendered envelope is '{rendered.envelope}', samples use "
            + ", ".join(sorted(model.envelopes)),
            rendered=rendered.envelope,
            sample=", ".join(sorted(model.envelopes)),
        )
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
        shape = (classify(pair.value), pair.quoted)
        if not model.accepts(pair.key, shape):
            seen = ", ".join(sorted(_label(s) for s in model.shapes[pair.key]))
            issues.add(
                "value_shape",
                pair.key,
                f"'{pair.key}' rendered as {_label(shape)}, samples have {seen}",
                rendered=_show(*pair),
                sample=model.sample_example(pair.key),
            )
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


def check_shape(
    profile: Profile,
    path: str,
    samples_dir: Path,
    *,
    representation: str | None = None,
    events: int = DEFAULT_EVENTS,
) -> ValidateResult:
    """Render `events` lines and compare them with the profile's selected sample lines.

    Raises ValidationFailed (with the full result as `data`) when the check does not pass.
    """
    if events < 1:
        raise InputError("--events must be at least 1")
    rep, fmt = resolve_format(profile, representation)
    if fmt.body.type != "kv":
        raise InputError(f"shape check for {fmt.body.type} bodies is not supported yet")
    body = fmt.body
    reference = load_reference(profile, body, samples_dir)
    if not reference.lines:
        _fail_no_lines(profile, path, rep, events, reference)
    lines = render_lines(
        profile, seed=SEED, start=START, interval=1.0, count=events, representation=rep
    )
    model = _Model(reference.lines)
    optional = {f.name for f in profile.fields if f.optional}
    issues = _Issues()
    for line in lines:
        try:
            rendered = parse_line(line, body)
        except KvParseError as exc:
            issues.add(
                "parse", "line", f"rendered line cannot be parsed: {exc}", rendered=line[:80]
            )
            continue
        _check_line(rendered, model, optional, issues)
    found = issues.all()
    result = ValidateResult(
        profile=profile.id,
        path=path,
        representation=rep,
        samples=reference.uses,
        events=events,
        passed=not found,
        issues=found,
        warnings=reference.warnings,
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
