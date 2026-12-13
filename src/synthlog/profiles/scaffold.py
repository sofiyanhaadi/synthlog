"""Draft profile from sample lines: deterministic, no LLM, no network.

Reads KV, CSV, JSON, CEF, LEEF, Winlogbeat JSON and free text.

The draft gets the envelope, the merged field order, types, quoting and a placeholder value
source per field. CSV drafts get one field per column (`colNN`, or the PAN-OS header names for
the first seven columns). A person or agent then replaces the placeholders that need domain
knowledge (see `synthlog profile scaffold --help`). JSON drafts get one field per
leaf path (`impactScope.desktopCount`); an array becomes one field whose `list` holds a single
element merged from all the elements seen. A Winlogbeat JSON document (`{"events": [...]}`)
gives an `xml` draft: the System section as `System.*` fields and the EventData of each event
ID as `e<ID>.<Name>` fields with one event type per ID; the order of the items comes from
`event.original` when the events have it. CEF and LEEF drafts get the header slots, one field
per key, and one event type per event ID with its own name, severity and keys. Free-text drafts
get one event type and message template per kind of message (see `textmine`).
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from typing import Any

import yaml
from pydantic import ValidationError

from synthlog.errors import InputError, ValidationFailed
from synthlog.models.validation import SampleUse
from synthlog.profiles import textmine
from synthlog.profiles.schema import (
    CEF_SEVERITY_WORDS,
    CefBody,
    CefHeader,
    CsvBody,
    KvBody,
    LeefBody,
    LeefHeader,
    Profile,
    cef_severity_ok,
    check_references,
)
from synthlog.render.formats.csv import needs_quotes
from synthlog.render.formats.kv import to_text
from synthlog.validate.parsers import envelope
from synthlog.validate.parsers.cef import CefParseError, parse_cef
from synthlog.validate.parsers.csv import CsvParseError, parse_csv
from synthlog.validate.parsers.json import JsonParseError, parse_json
from synthlog.validate.parsers.kv import KvPair, KvParseError, parse_kv
from synthlog.validate.parsers.leef import LeefParseError, parse_leef
from synthlog.validate.parsers.winlogbeat import (
    WinEvent,
    WinlogbeatError,
    looks_like_document,
    parse_document,
)
from synthlog.validate.shape import classify

MAX_ENUM = 20
_PRI = re.compile(r"^<(\d{1,3})>")
_FMT = {"date": "%Y-%m-%d", "time": "%H:%M:%S", "datetime_slash": "%Y/%m/%d %H:%M:%S"}
MIN_CSV_COMMAS = 5
# The first seven columns of every PAN-OS log type; lets `--select type=THREAT` work.
_PANOS_HEADER = (
    "future_use",
    "receive_time",
    "serial",
    "type",
    "subtype",
    "config_version",
    "generated_time",
)
_EPOCH = {19: "time.epoch_ns", 13: "time.epoch_ms", 10: "time.epoch_s"}
# Check Point Log Exporter: `[key:"value"; key2:"value2"]`, every value quoted, `"`, `\` and `]`
# escaped with a backslash (the KV body options that describe it).
BRACKET_BODY: dict[str, Any] = {
    "type": "kv",
    "quote_mode": "always",
    "pair_sep": "; ",
    "assign": ":",
    "prefix": "[",
    "suffix": "]",
    "escape": {"\\": "\\\\", '"': '\\"', "]": "\\]"},
}


@dataclass(frozen=True)
class SampleText:
    ref: str  # provenance reference recorded in the draft
    text: str


@dataclass
class Draft:
    text: str
    samples: list[SampleUse] = field(default_factory=list)
    fields: int = 0
    envelope: str = "none"
    single_line_fields: list[str] = field(default_factory=list)
    distinct_fields: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class _Stats:
    values: list[str] = field(default_factory=list)  # first occurrence per line
    quoted: list[bool] = field(default_factory=list)


def _flow(data: Any) -> str:
    """One-line YAML flow mapping or sequence."""
    dumped = yaml.safe_dump(
        data, default_flow_style=True, sort_keys=False, width=1 << 30, allow_unicode=True
    )
    return dumped.strip().removesuffix("...").strip()


def _merge_order(order: list[str], keys: list[str]) -> None:
    """Insert the keys of one line into `order`.

    A new key goes right after its predecessor in the line, past any keys the line does not
    have, so lines `a b d` and `a c d` merge to `a b c d`.
    """
    present = set(keys)
    prev: str | None = None
    for key in keys:
        if key in order:
            prev = key
            continue
        at = 0 if prev is None else order.index(prev) + 1
        while at < len(order) and order[at] not in present:
            at += 1
        order.insert(at, key)
        prev = key


def _first_pairs(pairs: list[KvPair]) -> list[KvPair]:
    seen: set[str] = set()
    out = []
    for pair in pairs:
        if pair.key not in seen:
            seen.add(pair.key)
            out.append(pair)
    return out


def _canonical_int(value: str) -> bool:
    return value.lstrip("-").isdigit() and str(int(value)) == value


def _field_type(values: list[str]) -> str:
    shapes = {classify(v) for v in values}
    if shapes == {"int"} and all(_canonical_int(v) for v in values):
        return "int"
    if shapes <= {"int", "float"} and "float" in shapes:
        # 10.10 and 1.50 would lose a digit as numbers, and 5 next to 1.5 would become 5.0
        return "float" if all(str(float(v)) == v for v in values) else "str"
    if shapes == {"ipv4"}:
        return "ip"
    return "str"


def _typed(value: str, kind: str) -> Any:
    if kind == "int":
        return int(value)
    if kind == "float":
        return float(value)
    return value


def _quote(kind: str, quoted: list[bool]) -> str | None:
    """A per-field `quote` override, or None when quote_mode 'strings' already does it."""
    if all(quoted):
        return "always" if kind != "str" else None
    if not any(quoted):
        return "never" if kind == "str" else None
    return None  # mixed in the samples: leave it to the body's quote_mode


def _source(name: str, kind: str, values: list[str], warnings: list[str]) -> dict[str, Any]:
    shapes = {classify(v) for v in values}
    if len(shapes) == 1 and next(iter(shapes)) in _FMT:
        return {"gen": "time.local", "fmt": _FMT[next(iter(shapes))]}
    if kind == "int" and "time" in name.lower():
        lengths = {len(v) for v in values}
        if len(lengths) == 1 and (gen := _EPOCH.get(lengths.pop())):
            return {"gen": gen}
    distinct = list(dict.fromkeys(values))
    if len(distinct) == 1:
        return {"const": _typed(distinct[0], kind)}
    if kind == "ip":
        return {"gen": "ip"}
    if kind == "int":
        numbers = [int(v) for v in values]
        return {"gen": "int", "args": {"min": min(numbers), "max": max(numbers)}}
    if len(distinct) > MAX_ENUM:
        warnings.append(f"'{name}' has {len(distinct)} distinct values; enum keeps the first 20")
    return {"enum": [_typed(v, kind) for v in distinct[:MAX_ENUM]]}


def _envelope(pris: list[int], kind: str = "pri") -> tuple[str, dict[str, Any]]:
    if not pris:
        if kind == "rfc3164":  # a header without <PRI>: use user.info, what PAN-OS sends
            return kind, {"type": kind, "facility": 1, "severity": 6}
        return "none", {"type": "none"}
    counts = Counter(pris)
    top = max(counts.values())
    pri = min(p for p, n in counts.items() if n == top)
    return kind, {"type": kind, "facility": pri // 8, "severity": pri % 8}


def _looks_bracket(samples: list[SampleText]) -> bool:
    """Check Point style: an RFC 5424 header, then a `[key:"value"; ...]` body, on some line."""
    options = KvBody.model_validate(BRACKET_BODY)
    for sample in samples:
        for raw in sample.text.split("\n"):
            line = raw.rstrip("\r")
            split = envelope.split(line)
            if split.type != "rfc5424" or not split.body.startswith("[") or '"' not in split.body:
                continue
            try:
                if parse_kv(split.body, options):
                    return True
            except KvParseError:
                continue
    return False


def _rfc5424_envelope(pris: list[int], headers: list[dict[str, str]]) -> dict[str, Any]:
    """Envelope options for RFC 5424 lines: PRI, UTC timestamps, app-name and PID range."""
    env = _envelope(pris, "rfc5424")[1]
    if env["type"] != "rfc5424":
        env = {"type": "rfc5424", "facility": 1, "severity": 6}
    if not headers:
        return env
    if all(h["timestamp"].endswith("Z") for h in headers):
        env["timezone"] = "utc"
    apps = Counter(h["app_name"] for h in headers if h["app_name"] != "-")
    if apps:
        env["app_name"] = {"const": apps.most_common(1)[0][0]}
    pids = [int(h["procid"]) for h in headers if h["procid"].isdigit()]
    if pids:
        env["procid"] = {"gen": "int", "args": {"min": min(pids), "max": max(pids)}}
    msgids = {h["msgid"] for h in headers if h["msgid"] != "-"}
    if len(msgids) == 1:
        env["msgid"] = {"const": msgids.pop()}
    return env


def _title(part: str) -> str:
    return part.replace("_", " ").title().replace(" ", "")


def build_draft(
    samples: list[SampleText],
    profile_id: str,
    *,
    select: dict[str, str] | None = None,
    vendor: str | None = None,
    product: str | None = None,
    log_type: str | None = None,
    today: date | None = None,
    version_ref: str | None = None,
) -> Draft:
    """Read `samples`, keep the lines matching `select`, write a draft profile."""
    select = select or {}
    parts = profile_id.split(".")
    if len(parts) != 3:
        raise InputError(f"invalid --id '{profile_id}'; use vendor.product.log_type")
    if (pipe := _pipe_kind(samples)) is not None:
        return _build_pipe_draft(
            samples,
            profile_id,
            pipe,
            select=select,
            vendor=vendor,
            product=product,
            log_type=log_type,
            today=today,
            version_ref=version_ref,
        )
    if any(looks_like_document(sample.text) for sample in samples):
        return _build_xml_draft(
            samples,
            profile_id,
            select=select,
            vendor=vendor,
            product=product,
            log_type=log_type,
            today=today,
            version_ref=version_ref,
        )
    if _looks_tagged(samples):
        return _build_text_draft(
            samples,
            profile_id,
            select=select,
            vendor=vendor,
            product=product,
            log_type=log_type,
            today=today,
            version_ref=version_ref,
        )
    bracket = _looks_bracket(samples)
    if not bracket and not _looks_json(samples) and _looks_csv(samples):
        return _build_csv_draft(
            samples,
            profile_id,
            select=select,
            vendor=vendor,
            product=product,
            log_type=log_type,
            today=today,
            version_ref=version_ref,
        )
    if _looks_json(samples):
        return _build_json_draft(
            samples,
            profile_id,
            select=select,
            vendor=vendor,
            product=product,
            log_type=log_type,
            today=today,
            version_ref=version_ref,
        )
    kv_options = KvBody.model_validate(BRACKET_BODY) if bracket else KvBody(type="kv")
    headers: list[dict[str, str]] = []
    order: list[str] = []
    stats: dict[str, _Stats] = {}
    line_keys: list[set[str]] = []
    pris: list[int] = []
    uses: list[SampleUse] = []
    warnings: list[str] = []
    for sample in samples:
        total = chosen = bad = 0
        for raw in sample.text.split("\n"):
            line = raw.rstrip("\r")
            if not line.strip():
                continue
            total += 1
            try:
                pairs = _first_pairs(parse_kv(envelope.split(line).body, kv_options))
            except KvParseError:
                bad += 1
                continue
            first = {p.key: p.value for p in pairs}
            if any(first.get(k) != to_text(v) for k, v in select.items()):
                continue
            chosen += 1
            if header := envelope.rfc5424_header(line):
                headers.append(header)
            if match := _PRI.match(line):
                pri = int(match[1])
                if pri // 8 <= 23:
                    pris.append(pri)
            _merge_order(order, [p.key for p in pairs])
            line_keys.append(set(first))
            for pair in pairs:
                item = stats.setdefault(pair.key, _Stats())
                item.values.append(pair.value)
                item.quoted.append(pair.quoted)
        uses.append(SampleUse(ref=sample.ref, lines=total, selected=chosen, unparsed=bad))
    if not line_keys and sum(u.lines for u in uses) == sum(u.unparsed for u in uses) > 0:
        return _build_text_draft(
            samples,
            profile_id,
            select=select,
            vendor=vendor,
            product=product,
            log_type=log_type,
            today=today,
            version_ref=version_ref,
        )
    if not line_keys:
        wanted = ", ".join(f"{k}={v}" for k, v in select.items())
        raise InputError(
            "no sample line matches --select"
            + (f" ({wanted})" if wanted else "; no parsable lines in the samples")
        )
    env_name, env = _envelope(pris)
    if bracket and headers:
        env_name, env = "rfc5424", _rfc5424_envelope(pris, headers)
    lines_total = len(line_keys)
    fields: list[dict[str, Any]] = []
    for name in order:
        item = stats[name]
        kind = _field_type(item.values)
        spec: dict[str, Any] = {"name": name, "type": kind}
        spec.update(_source(name, kind, item.values, warnings))
        if len(item.values) < lines_total:
            spec["optional"] = True
        if not bracket and (quote := _quote(kind, item.quoted)) is not None:
            spec["quote"] = quote
        fields.append(spec)
    single = [n for n in order if len(stats[n].values) == 1] if lines_total > 1 else []
    distinct = [
        n
        for n in order
        if len(stats[n].values) > 1 and len(set(stats[n].values)) == len(stats[n].values)
    ]
    day = today or date.today()
    out = [
        f"id: {profile_id}",
        f"vendor: {_flow(vendor or _title(parts[0]))}",
        f"product: {_flow(product or _title(parts[1]))}",
        f"log_type: {_flow(log_type or parts[2])}",
        *([f"version_ref: {_flow(version_ref)}"] if version_ref else []),
        "revision: 1",
        "status: draft",
        "provenance:",
        "  samples:",
        *(f"    - {_flow(s.ref)}" for s in samples),
    ]
    if select:
        out.append(f"  select: {_flow(select)}")
    out += [
        f"  authored_by: {_flow({'agent': 'synthlog-scaffold', 'date': day})}",
        "format:",
        f"  envelope: {_flow(env)}",
        f"  body: {_flow(BRACKET_BODY)}" if bracket else "  body: {type: kv, quote_mode: strings}",
        "fields:",
        *(f"  - {_flow(f)}" for f in fields),
        "event_types:",
        "  - {name: default}",
    ]
    text = "\n".join(out) + "\n"
    _check_loads(text)
    return Draft(
        text=text,
        samples=uses,
        fields=len(fields),
        envelope=env_name,
        single_line_fields=single,
        distinct_fields=distinct,
        warnings=warnings,
    )


def _check_loads(text: str) -> None:
    """The draft must always pass the schema; a failure here is a scaffold bug or odd input."""
    try:
        profile = Profile.model_validate(yaml.safe_load(text))
    except (ValidationError, yaml.YAMLError) as exc:
        raise ValidationFailed(f"scaffold produced an invalid draft: {exc}") from exc
    if issues := check_references(profile):
        raise ValidationFailed(f"scaffold produced an invalid draft: {issues[0].message}")


# --- CSV --------------------------------------------------------------------------------------


def _lines(sample: SampleText) -> list[str]:
    return [raw.rstrip("\r") for raw in sample.text.split("\n") if raw.strip()]


def _looks_csv(samples: list[SampleText]) -> bool:
    """CSV when no line reads as KV and some line has at least five commas."""
    kv = KvBody(type="kv")
    commas = False
    for sample in samples:
        for line in _lines(sample):
            body = envelope.split(line).body
            try:
                if parse_kv(body, kv):
                    return False
            except KvParseError:
                pass
            commas = commas or body.count(",") >= MIN_CSV_COMMAS
    return commas


_STAMP = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}$")


def _is_panos(row: list[str]) -> bool:
    return (
        len(row) > len(_PANOS_HEADER)
        and bool(_STAMP.match(row[1]) and _STAMP.match(row[6]))
        and re.fullmatch(r"[A-Z][A-Z-]*", row[3]) is not None
    )


def _column_names(rows: list[list[str]]) -> list[str]:
    """`colNN`, with the PAN-OS header names when the lines look like PAN-OS logs."""
    names = [f"col{i + 1:02d}" for i in range(len(rows[0]))]
    if all(_is_panos(r) for r in rows):
        names[: len(_PANOS_HEADER)] = _PANOS_HEADER
    return names


def _cell(row: list[str], key: str) -> str | None:
    """The value a `--select` key points at: a header name or `colNN`."""
    if _is_panos(row) and key in _PANOS_HEADER:
        return row[_PANOS_HEADER.index(key)]
    match = re.fullmatch(r"col(\d+)", key)
    index = int(match[1]) - 1 if match else -1
    return row[index] if 0 <= index < len(row) else None


def _csv_quote(values: list[str], quoted: list[bool], body: CsvBody) -> str | None:
    """`always` when every sample value is quoted although plain quoting would not do it."""
    if all(quoted) and not all(needs_quotes(v, body) for v in values):
        return "always"
    return None


@dataclass(frozen=True)
class _Row:
    kind: str  # envelope type found in the sample
    pri: int | None
    values: list[str]
    quoted: list[bool]


def _build_csv_draft(
    samples: list[SampleText],
    profile_id: str,
    *,
    select: dict[str, str],
    vendor: str | None,
    product: str | None,
    log_type: str | None,
    today: date | None,
    version_ref: str | None,
) -> Draft:
    parts = profile_id.split(".")
    options = CsvBody(type="csv")
    rows: list[_Row] = []
    uses: list[SampleUse] = []
    for sample in samples:
        total = bad = chosen = 0
        for line in _lines(sample):
            total += 1
            split = envelope.split(line)
            try:
                cells = parse_csv(split.body, options)
            except CsvParseError:
                bad += 1
                continue
            values = [c.value for c in cells]
            if any(_cell(values, k) != to_text(v) for k, v in select.items()):
                continue
            chosen += 1
            pri = int(m[1]) if (m := _PRI.match(line)) and int(m[1]) // 8 <= 23 else None
            rows.append(_Row(split.type, pri, values, [c.quoted for c in cells]))
        uses.append(SampleUse(ref=sample.ref, lines=total, selected=chosen, unparsed=bad))
    if not rows:
        wanted = ", ".join(f"{k}={v}" for k, v in select.items())
        raise InputError("no sample line matches --select" + (f" ({wanted})" if wanted else ""))
    widths = Counter(len(r.values) for r in rows)
    width = max(widths, key=lambda w: (widths[w], w))
    warnings: list[str] = []
    if len(widths) > 1:
        others = ", ".join(f"{w} ({n})" for w, n in sorted(widths.items()) if w != width)
        warnings.append(
            f"selected lines have {len(widths)} different column counts; the draft follows "
            f"{width} columns ({widths[width]} line(s)) and ignores: {others}"
        )
    rows = [r for r in rows if len(r.values) == width]
    names = _column_names([r.values for r in rows])
    kind = "rfc3164" if any(r.kind == "rfc3164" for r in rows) else "pri"
    env_name, env = _envelope([r.pri for r in rows if r.pri is not None], kind)
    if all(r.kind == "none" for r in rows):
        env_name, env = "none", {"type": "none"}
    fields: list[dict[str, Any]] = []
    for i, name in enumerate(names):
        values = [r.values[i] for r in rows]
        quoted = [r.quoted[i] for r in rows]
        kind_ = "str" if "" in values else _field_type(values)
        spec: dict[str, Any] = {"name": name, "type": kind_}
        spec.update(_source(name, kind_, values, warnings))
        if (q := _csv_quote(values, quoted, options)) is not None:
            spec["quote"] = q
        fields.append(spec)
    distinct = [
        n
        for i, n in enumerate(names)
        if len(rows) > 1
        and all(r.values[i] for r in rows)
        and len({r.values[i] for r in rows}) == len(rows)
    ]
    day = today or date.today()
    out = [
        f"# {width} columns, version_ref {version_ref or 'unknown (set version_ref)'}: "
        "the column count is part of the shape check",
        f"id: {profile_id}",
        f"vendor: {_flow(vendor or _title(parts[0]))}",
        f"product: {_flow(product or _title(parts[1]))}",
        f"log_type: {_flow(log_type or parts[2])}",
        *([f"version_ref: {_flow(version_ref)}"] if version_ref else []),
        "revision: 1",
        "status: draft",
        "provenance:",
        "  samples:",
        *(f"    - {_flow(s.ref)}" for s in samples),
    ]
    if select:
        out.append(f"  select: {_flow(select)}")
    out += [
        f"  authored_by: {_flow({'agent': 'synthlog-scaffold', 'date': day})}",
        "format:",
        f"  envelope: {_flow(env)}",
        "  body: {type: csv}",
        "fields:",
        *(f"  - {_flow(f)}" for f in fields),
        "event_types:",
        "  - {name: default}",
    ]
    text = "\n".join(out) + "\n"
    _check_loads(text)
    return Draft(
        text=text,
        samples=uses,
        fields=len(fields),
        envelope=env_name,
        single_line_fields=[],
        distinct_fields=distinct,
        warnings=warnings,
    )


# --- JSON -------------------------------------------------------------------------------------


def _json_lines(sample: SampleText) -> list[str]:
    return [raw.rstrip("\r") for raw in sample.text.split("\n") if raw.strip()]


def _looks_json(samples: list[SampleText]) -> bool:
    """JSON when some line is a JSON object."""
    for sample in samples:
        for line in _json_lines(sample):
            if line.lstrip().startswith("{"):
                try:
                    parse_json(line)
                except JsonParseError:
                    continue
                return True
    return False


def _fields_of(data: dict[str, Any], prefix: str = "") -> list[tuple[str, Any]]:
    """(dotted name, value) per field: a scalar, an empty object, or a whole array."""
    out: list[tuple[str, Any]] = []
    for key, value in data.items():
        name = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict) and value:
            out += _fields_of(value, name)
        else:
            out.append((name, value))
    return out


def _json_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _json_kind(values: list[Any]) -> str:
    """Field type from JSON-native types: a string that looks like a number stays a string."""
    kinds = {bool if isinstance(v, bool) else type(v) for v in values}
    if kinds == {bool}:
        return "bool"
    if kinds == {int}:
        return "int"
    if kinds <= {int, float}:
        return "float"
    if kinds == {str} and {classify(v) for v in values} == {"ipv4"}:
        return "ip"
    return "str"


def _skeleton(values: list[Any], path: str, warnings: list[str]) -> dict[str, Any]:
    """One value spec that stands for all `values` seen at `path` inside an array."""
    first = values[0]
    if any(type(v) is not type(first) for v in values):
        warnings.append(f"'{path}' mixes JSON types; the draft follows the first value")
    if isinstance(first, dict):
        dicts = [v for v in values if isinstance(v, dict)]
        keys: list[str] = []
        for item in dicts:
            _merge_order(keys, list(item))
        members = {
            k: _skeleton([d[k] for d in dicts if k in d], f"{path}.{k}", warnings) for k in keys
        }
        return {"object": members}
    if isinstance(first, list):
        elements = [e for v in values if isinstance(v, list) for e in v]
        return {"list": [_skeleton(elements, f"{path}[]", warnings)] if elements else []}
    return {"const": first}


def _json_source(name: str, kind: str, values: list[Any], warnings: list[str]) -> dict[str, Any]:
    texts = [_json_text(v) for v in values]
    if kind == "str" and {classify(t) for t in texts} == {"datetime_iso"}:
        if all(t.endswith("Z") for t in texts):
            fractions = all("." in t for t in texts)
            return (
                {"gen": "time.iso"}
                if fractions
                else {
                    "gen": "time.utc",
                    "fmt": "%Y-%m-%dT%H:%M:%SZ",
                }
            )
    distinct = list(dict.fromkeys(values))
    if kind == "bool":
        return {"const": distinct[0]} if len(distinct) == 1 else {"enum": [True, False]}
    return _source(name, kind, texts, warnings)


def _build_json_draft(
    samples: list[SampleText],
    profile_id: str,
    *,
    select: dict[str, str],
    vendor: str | None,
    product: str | None,
    log_type: str | None,
    today: date | None,
    version_ref: str | None,
) -> Draft:
    parts = profile_id.split(".")
    order: list[str] = []
    seen: dict[str, list[Any]] = {}
    uses: list[SampleUse] = []
    lines = 0
    for sample in samples:
        total = chosen = bad = 0
        for line in _json_lines(sample):
            total += 1
            try:
                pairs = parse_json(line)
            except JsonParseError:
                bad += 1
                continue
            first: dict[str, str] = {}
            for pair in pairs:
                first.setdefault(pair.key, pair.value)
            if any(first.get(k) != to_text(v) for k, v in select.items()):
                continue
            chosen += 1
            lines += 1
            fields = _fields_of(json.loads(line))
            _merge_order(order, [n for n, _ in fields])
            for name, value in fields:
                seen.setdefault(name, []).append(value)
        uses.append(SampleUse(ref=sample.ref, lines=total, selected=chosen, unparsed=bad))
    if not lines:
        wanted = ", ".join(f"{k}={v}" for k, v in select.items())
        raise InputError(
            "no sample line matches --select"
            + (f" ({wanted})" if wanted else "; no parsable lines in the samples")
        )
    warnings: list[str] = []
    fields_out: list[dict[str, Any]] = []
    for name in order:
        values = seen[name]
        present = [v for v in values if v is not None]
        spec: dict[str, Any] = {"name": name}
        if present and all(isinstance(v, list) for v in present):
            warnings.append(f"'{name}' is an array: the draft has one merged element to review")
            spec.update(_skeleton(present, name, warnings))
        elif present and all(isinstance(v, dict) for v in present):
            spec["object"] = {}  # an empty object in every sample
        elif not present:
            spec.update({"const": None})
        else:
            if any(isinstance(v, list | dict) for v in present):
                warnings.append(f"'{name}' is a list in some samples and a value in others")
                present = [v for v in present if not isinstance(v, list | dict)] or present[:1]
            kind = _json_kind(present)
            spec["type"] = kind
            spec.update(_json_source(name, kind, present, warnings))
        if len(values) < lines:
            spec["optional"] = True
        fields_out.append(spec)
    single = [n for n in order if len(seen[n]) == 1] if lines > 1 else []
    distinct = [
        n
        for n in order
        if len(seen[n]) > 1 and len({_json_text(v) for v in seen[n]}) == len(seen[n])
    ]
    day = today or date.today()
    out = [
        f"id: {profile_id}",
        f"vendor: {_flow(vendor or _title(parts[0]))}",
        f"product: {_flow(product or _title(parts[1]))}",
        f"log_type: {_flow(log_type or parts[2])}",
        *([f"version_ref: {_flow(version_ref)}"] if version_ref else []),
        "revision: 1",
        "status: draft",
        "provenance:",
        "  samples:",
        *(f"    - {_flow(s.ref)}" for s in samples),
    ]
    if select:
        out.append(f"  select: {_flow(select)}")
    out += [
        f"  authored_by: {_flow({'agent': 'synthlog-scaffold', 'date': day})}",
        "format:",
        "  envelope: {type: none}",
        "  body: {type: json}",
        "fields:",
        *(f"  - {_flow(f)}" for f in fields_out),
        "event_types:",
        "  - {name: default}",
    ]
    text = "\n".join(out) + "\n"
    _check_loads(text)
    return Draft(
        text=text,
        samples=uses,
        fields=len(fields_out),
        envelope="none",
        single_line_fields=single,
        distinct_fields=distinct,
        warnings=warnings,
    )


# --- XML (Windows events) ---------------------------------------------------------------------

_PER_EVENT = (
    "System.EventID",
    "System.Version",
    "System.Level",
    "System.Task",
    "System.Opcode",
    "System.Keywords",
)
_IMPLICIT = ("System.Correlation", "System.Security")
_SEVEN_DIGITS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z$")
_MILLIS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


def _xml_source(key: str, kind: str, values: list[str], warnings: list[str]) -> dict[str, Any]:
    """Value source of one XML field: a time, a record counter, or the generic guess."""
    if key == "System.TimeCreated.SystemTime":
        if any(_SEVEN_DIGITS.match(v) for v in values):  # the XML's own form wins
            return {"gen": "time.utc", "fmt": "%Y-%m-%dT%H:%M:%S.%f0Z"}
        if all(_MILLIS.match(v) for v in values):
            return {"gen": "time.iso"}
    if key == "System.EventRecordID" and kind == "int":
        return {"gen": "counter", "args": {"start": min(int(v) for v in values)}}
    return _source(key, kind, values, warnings)


def _build_xml_draft(
    samples: list[SampleText],
    profile_id: str,
    *,
    select: dict[str, str],
    vendor: str | None,
    product: str | None,
    log_type: str | None,
    today: date | None,
    version_ref: str | None,
) -> Draft:
    parts = profile_id.split(".")
    events: list[WinEvent] = []
    uses: list[SampleUse] = []
    warnings: list[str] = []
    for sample in samples:
        total = chosen = bad = 0
        if not looks_like_document(sample.text):
            warnings.append(f"{sample.ref}: not a Winlogbeat JSON document, skipped")
            uses.append(SampleUse(ref=sample.ref, lines=0, selected=0, unparsed=0))
            continue
        for event in parse_document(sample.text):
            total += 1
            if isinstance(event, WinlogbeatError):
                bad += 1
                continue
            first: dict[str, str] = {}
            for pair in event.pairs:
                first.setdefault(pair.key, pair.value)
            if any(first.get(k) != to_text(v) for k, v in select.items()):
                continue
            chosen += 1
            events.append(event)
        uses.append(SampleUse(ref=sample.ref, lines=total, selected=chosen, unparsed=bad))
    if not events:
        wanted = ", ".join(f"{k}={v}" for k, v in select.items())
        raise InputError(
            "no sample event matches --select"
            + (f" ({wanted})" if wanted else "; no Winlogbeat events in the samples")
        )

    def event_id(event: WinEvent) -> str:
        return next(p.value for p in event.pairs if p.key == "System.EventID")

    by_id: dict[str, list[WinEvent]] = {}
    for event in events:
        by_id.setdefault(event_id(event), []).append(event)
    many = len(by_id) > 1
    if any(not e.ordered for e in events):
        warnings.append(
            "some events have no event.original: the order of their EventData items is the "
            "JSON object's, not the real one; check it against the Windows documentation"
        )

    fields: list[dict[str, Any]] = []
    # System section: one list of keys, in the order of the first event
    system_order: list[str] = []
    for event in events:
        _merge_order(system_order, [p.key for p in event.pairs if p.key.startswith("System.")])
    system_values: dict[str, list[str]] = {k: [] for k in system_order}
    for event in events:
        for key, value in {p.key: p.value for p in event.pairs}.items():
            if key in system_values:
                system_values[key].append(value)
    first_id = next(iter(by_id))
    per_type: dict[str, dict[str, Any]] = {i: {} for i in by_id}
    for key in system_order:
        values = system_values[key]
        if key in _IMPLICIT and not any(values):
            continue  # an empty <Correlation/> or <Security/>: the formatter always writes it
        if many and key in _PER_EVENT:
            firsts = {
                i: [p.value for e in group for p in e.pairs if p.key == key]
                for i, group in by_id.items()
            }
            base = firsts[first_id]
            for i, found in firsts.items():
                if found and set(found) != set(base) and len(set(found)) == 1:
                    per_type[i][key] = _typed(found[0], _field_type(found))
            values = base
        kind = _field_type(values)
        spec: dict[str, Any] = {"name": key, "type": kind}
        spec.update(_xml_source(key, kind, values, warnings))
        fields.append(spec)
    # EventData: one group per event ID
    seen: dict[str, dict[str, list[str]]] = {}
    for i, group in by_id.items():
        order: list[str] = []
        values: dict[str, list[str]] = {}
        for event in group:
            data = [p for p in event.pairs if p.key.startswith("EventData.")]
            _merge_order(order, [p.key for p in data])
            for pair in data:
                values.setdefault(pair.key, []).append(pair.value)
        seen[i] = values
        for key in order:
            name = f"e{i}.{key.partition('.')[2]}" if many else key
            kind = _field_type(values[key])
            spec = {"name": name, "type": kind}
            spec.update(_source(name, kind, values[key], warnings))
            if len(values[key]) < len(group):
                spec["optional"] = True
            fields.append(spec)
    event_types: list[dict[str, Any]] = []
    for i, group in by_id.items():
        item: dict[str, Any] = {"name": f"event_{i}" if many else "default"}
        if many:
            item["weight"] = len(group)
            item["include"] = ["System.*", f"e{i}.*"]
        if per_type[i]:
            item["set"] = per_type[i]
        event_types.append(item)
    day = today or date.today()
    out = [
        f"id: {profile_id}",
        f"vendor: {_flow(vendor or _title(parts[0]))}",
        f"product: {_flow(product or _title(parts[1]))}",
        f"log_type: {_flow(log_type or parts[2])}",
        *([f"version_ref: {_flow(version_ref)}"] if version_ref else []),
        "revision: 1",
        "status: draft",
        "provenance:",
        "  samples:",
        *(f"    - {_flow(s.ref)}" for s in samples),
    ]
    if select:
        out.append(f"  select: {_flow(select)}")
    out += [
        f"  authored_by: {_flow({'agent': 'synthlog-scaffold', 'date': day})}",
        "format:",
        "  envelope: {type: none}",
        "  body: {type: xml}",
        "fields:",
        *(f"  - {_flow(f)}" for f in fields),
        "event_types:",
        *(f"  - {_flow(e)}" for e in event_types),
    ]
    text = "\n".join(out) + "\n"
    _check_loads(text)
    return Draft(
        text=text,
        samples=uses,
        fields=len(fields),
        envelope="none",
        single_line_fields=[],
        distinct_fields=[],
        warnings=warnings,
    )


# --- CEF and LEEF -----------------------------------------------------------------------------

_CEF_VERSION = re.compile(r"^CEF:(\d+)\|")
_LEEF_HEAD = re.compile(r"^LEEF:([12]\.0)(?:\|[^|]*){4}\|(?:([^|]*)\|)?")
# Keys that hold a time without saying so (CEF: rt, art, start, end, mrt).
_TIME_KEYS = frozenset({"rt", "art", "mrt", "start", "end"})
# The CEF and LEEF text times, `Nov 30 2026 14:05:12` with or without milliseconds.
_TEXT_TIMES = (
    (re.compile(r"^[A-Z][a-z]{2} \d{2} \d{4} \d{2}:\d{2}:\d{2}$"), "%b %d %Y %H:%M:%S"),
    (re.compile(r"^[A-Z][a-z]{2} \d{2} \d{4} \d{2}:\d{2}:\d{2}\.\d{3}$"), "%b %d %Y %H:%M:%S.%L"),
)


@dataclass(frozen=True)
class _Event:
    """One CEF or LEEF sample line: the header values in order, then its key=value pairs."""

    head: list[str]
    pairs: dict[str, str]
    envelope: str
    pri: int | None
    syslog: dict[str, str] | None  # the RFC 5424 header fields
    body: tuple[str, str]  # CEF version and "", or LEEF version and delimiter as written


def _pipe_kind(samples: list[SampleText]) -> str | None:
    """`cef` or `leef` when some line carries such a body."""
    kinds: set[str] = set()
    for sample in samples:
        for line in _lines(sample):
            body = envelope.split(line).body
            if body.startswith(("- CEF:", "- LEEF:")):
                raise InputError(
                    "the samples have an RFC 5424 header whose structured data is '-' before the "
                    "CEF or LEEF body; synthlog cannot write that header yet"
                )
            if body.startswith("CEF:"):
                kinds.add("cef")
            elif body.startswith("LEEF:"):
                kinds.add("leef")
    if len(kinds) > 1:
        raise InputError("the samples mix CEF and LEEF lines; scaffold one format at a time")
    return kinds.pop() if kinds else None


def _pipe_event(line: str, kind: str) -> _Event | None:
    split = envelope.split(line)
    try:
        if kind == "cef":
            pairs = parse_cef(split.body, CefBody(type="cef"))
            version = _CEF_VERSION.match(split.body)
            if version is None or version[1] not in ("0", "1"):
                return None
            written, size = (version[1], ""), 6
        else:
            pairs = parse_leef(split.body, LeefBody(type="leef"))
            head = _LEEF_HEAD.match(split.body)
            if head is None:
                return None
            written, size = (head[1], (head[2] or "") if head[1] == "2.0" else ""), 4
    except (CefParseError, LeefParseError):
        return None
    pri = int(m[1]) if (m := _PRI.match(line)) and int(m[1]) // 8 <= 23 else None
    return _Event(
        head=[p.value for p in pairs[:size]],
        pairs={p.key: p.value for p in _first_pairs(pairs[size:])},
        envelope=split.type,
        pri=pri,
        syslog=envelope.rfc5424_header(line),
        body=written,
    )


def _header_names(kind: str, keys: set[str]) -> tuple[list[str], dict[str, str]]:
    """The profile field of each header slot, and the `header:` block when one is renamed.

    A slot keeps its default name unless a key of the pairs has that name too.
    """
    header = CefHeader() if kind == "cef" else LeefHeader()
    names: list[str] = []
    renamed: dict[str, str] = {}
    for slot, default in header.model_dump().items():
        name = default
        while name in keys:
            name = "header" + name[0].upper() + name[1:]
        if name != default:
            renamed[slot] = name
        names.append(name)
    return names, renamed


def _cef_severity(value: str) -> str:
    """The CEF severity `value` stands for: some products write `high` or leave it empty."""
    if cef_severity_ok(value):
        return value
    words = {w.lower(): w for w in CEF_SEVERITY_WORDS}
    return words.get(value.strip().lower(), "Unknown")


def _pipe_source(name: str, kind: str, values: list[str], warnings: list[str]) -> dict[str, Any]:
    """Value source of one pair: a time by its form, or the generic guess."""
    for pattern, fmt in _TEXT_TIMES:
        if all(pattern.match(v) for v in values):
            return {"gen": "time.local", "fmt": fmt}
    return _source("time" if name in _TIME_KEYS else name, kind, values, warnings)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:40].rstrip("_")


def _type_name(group: list[_Event], event_id: str, kind: str, used: set[str]) -> str:
    """An event type name from the event's name (CEF) or ID, unique in the profile."""
    titles = {e.head[4] for e in group} if kind == "cef" else {event_id}
    base = _slug(titles.pop()) if len(titles) == 1 else ""
    if not base or not base[0].isalpha():
        base = f"event_{_slug(event_id)}".rstrip("_")
    name, n = base, 2
    while name in used:
        name, n = f"{base}_{n}", n + 1
    used.add(name)
    return name


def _build_pipe_draft(
    samples: list[SampleText],
    profile_id: str,
    kind: str,
    *,
    select: dict[str, str],
    vendor: str | None,
    product: str | None,
    log_type: str | None,
    today: date | None,
    version_ref: str | None,
) -> Draft:
    """CEF or LEEF: the header slots, one field per key, one event type per event ID."""
    parts = profile_id.split(".")
    read = [(sample, [_pipe_event(x, kind) for x in _lines(sample)]) for sample in samples]
    keys = {k for _, found in read for e in found if e is not None for k in e.pairs}
    names, renamed = _header_names(kind, keys)
    events: list[_Event] = []
    uses: list[SampleUse] = []
    for sample, found in read:
        parsed = [e for e in found if e is not None]
        chosen = [
            e
            for e in parsed
            if all(
                {**e.pairs, **dict(zip(names, e.head, strict=True))}.get(k) == to_text(v)
                for k, v in select.items()
            )
        ]
        events += chosen
        uses.append(
            SampleUse(
                ref=sample.ref,
                lines=len(found),
                selected=len(chosen),
                unparsed=len(found) - len(parsed),
            )
        )
    if not events:
        wanted = ", ".join(f"{k}={v}" for k, v in select.items())
        raise InputError(
            "no sample line matches --select"
            + (f" ({wanted})" if wanted else "; no parsable lines in the samples")
        )
    warnings: list[str] = []
    env_kind = Counter(e.envelope for e in events).most_common(1)[0][0]
    framed = [e for e in events if e.envelope == env_kind]
    if len(framed) < len(events):
        warnings.append(
            f"the samples have different syslog headers; the draft follows '{env_kind}' "
            f"({len(framed)} of {len(events)} lines)"
        )
    pris = [e.pri for e in framed if e.pri is not None]
    if env_kind == "rfc5424":
        env = _rfc5424_envelope(pris, [e.syslog for e in framed if e.syslog])
    else:
        env = _envelope(pris, env_kind)[1]

    bodies = Counter(e.body for e in events)
    version, delimiter = bodies.most_common(1)[0][0]
    if len(bodies) > 1:
        warnings.append(
            f"the samples use {len(bodies)} different {kind.upper()} versions or delimiters; "
            "the draft follows the most common one"
        )
    body: dict[str, Any] = {"type": kind, "version": int(version) if kind == "cef" else version}
    if delimiter:
        body["delimiter"] = delimiter
    if renamed:
        body["header"] = renamed
        warnings.append(
            "header fields renamed because a key has the same name: " + ", ".join(renamed.values())
        )

    heads = [[e.head[i] for e in events] for i in range(len(names))]
    if kind == "cef":
        fixed = [_cef_severity(v) for v in heads[5]]
        if wrong := sorted({a for a, b in zip(heads[5], fixed, strict=True) if a != b}):
            warnings.append(
                "severity is not 0-10 or a CEF word in the samples ("
                + ", ".join(f"'{v}'" for v in wrong)
                + "); the draft uses the nearest CEF word or Unknown"
            )
        heads[5] = fixed
    fields: list[dict[str, Any]] = []
    for name, values in zip(names, heads, strict=True):
        # versions and IDs are text: 10.10 is not the number 10.1
        field_kind = "int" if name == names[-1] and kind == "cef" else "str"
        if field_kind == "int" and _field_type(values) != "int":
            field_kind = "str"
        spec: dict[str, Any] = {"name": name, "type": field_kind}
        if field_kind == "int":
            numbers = list(dict.fromkeys(int(v) for v in values))
            spec.update({"const": numbers[0]} if len(numbers) == 1 else {"enum": numbers})
        else:
            # header text is never a time or a number, so no generator is guessed for it
            distinct = list(dict.fromkeys(values))
            if len(distinct) > MAX_ENUM:
                warnings.append(
                    f"'{name}' has {len(distinct)} distinct values; enum keeps the first 20"
                )
            spec.update(
                {"const": distinct[0]} if len(distinct) == 1 else {"enum": distinct[:MAX_ENUM]}
            )
        fields.append(spec)
    order: list[str] = []
    seen: dict[str, list[str]] = {}
    for event in events:
        _merge_order(order, list(event.pairs))
        for key, value in event.pairs.items():
            seen.setdefault(key, []).append(value)
    for key in order:
        field_kind = _field_type(seen[key])
        spec = {"name": key, "type": field_kind}
        spec.update(_pipe_source(key, field_kind, seen[key], warnings))
        if len(seen[key]) < len(events):
            spec["optional"] = True
        fields.append(spec)

    event_types = _pipe_event_types(events, kind, names, heads, order, warnings)
    day = today or date.today()
    out = [
        f"id: {profile_id}",
        f"vendor: {_flow(vendor or _title(parts[0]))}",
        f"product: {_flow(product or _title(parts[1]))}",
        f"log_type: {_flow(log_type or parts[2])}",
        *([f"version_ref: {_flow(version_ref)}"] if version_ref else []),
        "revision: 1",
        "status: draft",
        "provenance:",
        "  samples:",
        *(f"    - {_flow(s.ref)}" for s in samples),
    ]
    if select:
        out.append(f"  select: {_flow(select)}")
    out += [
        f"  authored_by: {_flow({'agent': 'synthlog-scaffold', 'date': day})}",
        "format:",
        f"  envelope: {_flow(env)}",
        f"  body: {_flow(body)}",
        "fields:",
        *(f"  - {_flow(f)}" for f in fields),
        "event_types:",
        *(f"  - {_flow(e)}" for e in event_types),
    ]
    text = "\n".join(out) + "\n"
    _check_loads(text)
    return Draft(
        text=text,
        samples=uses,
        fields=len(fields),
        envelope=env_kind,
        single_line_fields=[k for k in order if len(seen[k]) == 1] if len(events) > 1 else [],
        distinct_fields=[
            k for k in order if len(seen[k]) > 1 and len(set(seen[k])) == len(seen[k])
        ],
        warnings=warnings,
    )


def _pipe_event_types(
    events: list[_Event],
    kind: str,
    names: list[str],
    heads: list[list[str]],
    order: list[str],
    warnings: list[str],
) -> list[dict[str, Any]]:
    """One event type per event ID, so that an ID keeps its own name, severity and keys.

    `set` holds what the header and the custom labels (`cs1Label`) are for this ID; `exclude`
    the keys no line of this ID has.
    """
    id_at = 3  # both headers: vendor, product, version, event ID
    groups: dict[str, list[int]] = {}
    for at, event_id in enumerate(heads[id_at]):
        groups.setdefault(event_id, []).append(at)
    if len(groups) == 1:
        return [{"name": "default"}]
    if len(groups) > MAX_ENUM:
        warnings.append(
            f"the samples have {len(groups)} event IDs; the draft has event types for the "
            f"{MAX_ENUM} most common ones, use --select {names[id_at]}=ID for another"
        )
        common = sorted(groups, key=lambda i: -len(groups[i]))[:MAX_ENUM]
        groups = {i: g for i, g in groups.items() if i in common}
    out: list[dict[str, Any]] = []
    used: set[str] = set()
    for event_id, group in groups.items():
        mine = [events[at] for at in group]
        changed: dict[str, Any] = {}
        for name, values in zip(names, heads, strict=True):
            found = list(dict.fromkeys(values[at] for at in group))
            if set(found) != set(values):
                number = name == names[-1] and kind == "cef" and _field_type(values) == "int"
                typed = [int(v) if number else v for v in found[:MAX_ENUM]]
                changed[name] = typed[0] if len(typed) == 1 else {"enum": typed}
        for key in order:
            labels = {e.pairs[key] for e in mine if key in e.pairs}
            everywhere = {e.pairs[key] for e in events if key in e.pairs}
            if key.endswith("Label") and len(labels) == 1 and labels != everywhere:
                changed[key] = labels.pop()
        item: dict[str, Any] = {
            "name": _type_name(mine, event_id, kind, used),
            "weight": len(group),
        }
        if changed:
            item["set"] = changed
        if absent := [k for k in order if not any(k in e.pairs for e in mine)]:
            item["exclude"] = absent
        out.append(item)
    return out


# --- free text --------------------------------------------------------------------------------


def _looks_tagged(samples: list[SampleText]) -> bool:
    """Cisco style: most lines carry a `%NAME-severity-ID` tag."""
    lines = [line for sample in samples for line in _lines(sample)]
    return sum(textmine.TAG.search(line) is not None for line in lines) * 2 > len(lines)


def _braces(text: str) -> str:
    return text.replace("{", "{{").replace("}", "}}")


def _template(slots: list[textmine.Slot], prefix: str = "") -> str:
    return "".join(_braces(s.text) if s.name is None else f"{{{prefix}{s.name}}}" for s in slots)


def _text_source(slot: textmine.Slot, name: str, warnings: list[str]) -> dict[str, Any]:
    """Type and value source of one field of a template."""
    values = list(slot.values)
    if slot.kind == "time":
        for pattern, fmt in textmine.TIMES:
            if pattern.fullmatch(values[0]):
                return {"type": "str", "gen": "time.local", "fmt": fmt}
    kind = _field_type(values)
    return {"type": kind, **_source(name, kind, values, warnings)}


def _message_name(message: textmine.Message, used: set[str]) -> str:
    """An event type name: the message ID, or the first fixed words of the message."""
    if message.message_id is not None:
        base = _slug(message.message_id)
    else:
        fixed = " ".join(s.text for s in message.slots if s.name is None)
        base = _slug(" ".join(re.findall(r"[A-Za-z]\w*", fixed)[:4]))
    if not base or not base[0].isalpha():
        base = f"m{base}" if base else "message"
    name, n = base, 2
    while name in used:
        name, n = f"{base}_{n}", n + 1
    used.add(name)
    return name


def _build_text_draft(
    samples: list[SampleText],
    profile_id: str,
    *,
    select: dict[str, str],
    vendor: str | None,
    product: str | None,
    log_type: str | None,
    today: date | None,
    version_ref: str | None,
) -> Draft:
    """Free text: one event type per message template found in the lines."""
    parts = profile_id.split(".")
    lines = [(n, line) for n, sample in enumerate(samples) for line in _lines(sample)]
    splits = [envelope.split(line) for _, line in lines]
    warnings: list[str] = []
    env_kind = Counter(s.type for s in splits).most_common(1)[0][0] if splits else "none"
    framed = [i for i, s in enumerate(splits) if s.type == env_kind]
    chosen_by = {k: to_text(v) for k, v in select.items()}
    try:
        mined = textmine.mine([splits[i].body for i in framed], chosen_by)
    except KeyError as exc:
        raise InputError(
            f"cannot select free-text lines by {exc}; only a field of the start every line "
            "shares works (message_id, level, hostname)"
        ) from None
    if mined is None:
        raise InputError("no parsable lines in the samples")
    if not mined.messages:
        wanted = ", ".join(f"{k}={v}" for k, v in select.items())
        raise InputError(f"no sample line matches --select ({wanted})")
    read = [framed[i] for i in mined.used]  # index into `lines` per prefix value
    if len(read) < len(lines):
        warnings.append(
            f"{len(lines) - len(read)} line(s) start differently (another syslog header, time "
            "or tag layout) and are not in the draft"
        )
    header = {s.name: s for s in mined.prefix if s.name is not None}
    place = {line: at for at, line in enumerate(mined.used)}  # line -> position in prefix values
    total = Counter(n for n, _ in lines)
    parsed = Counter(lines[i][0] for i in read)
    kept = Counter(lines[framed[i]][0] for i in mined.kept)
    uses = [
        SampleUse(ref=s.ref, lines=total[n], selected=kept[n], unparsed=total[n] - parsed[n])
        for n, s in enumerate(samples)
    ]
    messages = mined.messages
    if len(messages) > MAX_ENUM:
        warnings.append(
            f"the samples have {len(messages)} different messages; the draft has the {MAX_ENUM} "
            "most common ones"
            + (", use --select message_id=ID for another" if "message_id" in header else "")
        )
        common = sorted(messages, key=lambda m: -len(m.lines))[:MAX_ENUM]
        messages = [m for m in messages if any(m is c for c in common)]

    pris = [
        int(m[1]) for i in read if (m := _PRI.match(lines[i][1])) is not None and int(m[1]) <= 191
    ]
    if env_kind == "rfc5424":
        syslog = [h for i in read if (h := envelope.rfc5424_header(lines[i][1])) is not None]
        env = _rfc5424_envelope(pris, syslog)
    else:
        env = _envelope(pris, env_kind)[1]
    if (
        pris
        and len(pris) == len(mined.levels)
        and all(p % 8 == int(v) for p, v in zip(pris, mined.levels, strict=True))
    ):
        env["severity"] = {"from": "event.level"}
    if env_kind == "rfc3164":  # `Nov 30 07:00:00 fw1: message`: the colon is part of the header
        hosts = [lines[i][1].removesuffix(splits[i].body).split()[-1] for i in read]
        if all(h.endswith(":") for h in hosts):
            env["hostname"] = {"const": Counter(hosts).most_common(1)[0][0]}

    fields: list[dict[str, Any]] = []
    for name, slot in header.items():
        if name == "hostname":
            fields.append({"name": name, "type": "str", "from": "device.hostname"})
            continue
        chosen = [slot.values[place[i]] for i in mined.kept]
        spec: dict[str, Any] = {"name": name}
        if name in ("message_id", "facility"):  # an ID is text, also when it is all digits
            ids = list(dict.fromkeys(chosen))[:MAX_ENUM]
            spec |= {"type": "str", **({"const": ids[0]} if len(ids) == 1 else {"enum": ids})}
        else:
            part = textmine.Slot(name=name, kind=slot.kind, values=tuple(chosen))
            spec |= _text_source(part, name, warnings)
        fields.append(spec)
    templates: dict[str, str] = {}
    event_types: list[dict[str, Any]] = []
    used: set[str] = set()
    distinct: list[str] = []
    for message in messages:
        name = _message_name(message, used)
        templates[name] = _template(message.slots, f"{name}.")
        own = [s for s in message.slots if s.name is not None]
        for slot in own:
            spec = {"name": f"{name}.{slot.name}"}
            spec |= _text_source(slot, spec["name"], warnings)
            fields.append(spec)
            if len(slot.values) > 1 and len(set(slot.values)) == len(slot.values):
                distinct.append(spec["name"])
        item: dict[str, Any] = {"name": name, "weight": len(message.lines)}
        changed: dict[str, Any] = {}
        for key in ("level", "message_id"):
            if key in header:
                found = list(dict.fromkeys(header[key].values[place[i]] for i in message.lines))
                typed = [int(v) if key == "level" else v for v in found]
                changed[key] = typed[0] if len(typed) == 1 else {"enum": typed}
        if changed:
            item["set"] = changed
        if len(messages) > 1:
            item["include"] = [*header, *([f"{name}.*"] if own else [])]
        event_types.append(item)
    if not fields:
        raise InputError("the sample lines are all the same text; there is nothing to vary")

    day = today or date.today()
    out = [
        f"id: {profile_id}",
        f"vendor: {_flow(vendor or _title(parts[0]))}",
        f"product: {_flow(product or _title(parts[1]))}",
        f"log_type: {_flow(log_type or parts[2])}",
        *([f"version_ref: {_flow(version_ref)}"] if version_ref else []),
        "revision: 1",
        "status: draft",
        "provenance:",
        "  samples:",
        *(f"    - {_flow(s.ref)}" for s in samples),
    ]
    if select:
        out.append(f"  select: {_flow(select)}")
    out += [
        f"  authored_by: {_flow({'agent': 'synthlog-scaffold', 'date': day})}",
        "format:",
        f"  envelope: {_flow(env)}",
        "  body:",
        "    type: text",
        *([f"    prefix: {_flow(_template(mined.prefix))}"] if mined.prefix else []),
        "    templates:",
        *(f"      {name}: {_flow(text)}" for name, text in templates.items()),
        "fields:",
        *(f"  - {_flow(f)}" for f in fields),
        "event_types:",
        *(f"  - {_flow(e)}" for e in event_types),
    ]
    text = "\n".join(out) + "\n"
    _check_loads(text)
    return Draft(
        text=text,
        samples=uses,
        fields=len(fields),
        envelope=env_kind,
        distinct_fields=distinct,
        warnings=warnings,
    )
