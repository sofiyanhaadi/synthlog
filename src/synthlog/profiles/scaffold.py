"""Draft profile from KV sample lines: deterministic, no LLM, no network.

The draft gets the envelope, the merged field order, types, quoting and a placeholder value
source per field. A person or agent then replaces the placeholders that need domain
knowledge (see `profile scaffold` in the SPEC, section 5.3).
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from typing import Any

import yaml
from pydantic import ValidationError

from synthlog.errors import InputError, ValidationFailed
from synthlog.models.validation import SampleUse
from synthlog.profiles.schema import KvBody, Profile, check_references
from synthlog.render.formats.kv import to_text
from synthlog.validate.parsers import envelope
from synthlog.validate.parsers.kv import KvPair, KvParseError, parse_kv
from synthlog.validate.shape import classify

MAX_ENUM = 20
_PRI = re.compile(r"^<(\d{1,3})>")
_FMT = {"date": "%Y-%m-%d", "time": "%H:%M:%S"}
_EPOCH = {19: "time.epoch_ns", 13: "time.epoch_ms", 10: "time.epoch_s"}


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
        return "float"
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
    if shapes == {"date"} or shapes == {"time"}:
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


def _envelope(pris: list[int]) -> tuple[str, dict[str, Any]]:
    if not pris:
        return "none", {"type": "none"}
    counts = Counter(pris)
    top = max(counts.values())
    pri = min(p for p, n in counts.items() if n == top)
    return "pri", {"type": "pri", "facility": pri // 8, "severity": pri % 8}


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
) -> Draft:
    """Read KV lines from `samples`, keep those matching `select`, and write a draft profile."""
    select = select or {}
    parts = profile_id.split(".")
    if len(parts) != 3:
        raise InputError(f"invalid --id '{profile_id}'; use vendor.product.log_type")
    kv_options = KvBody(type="kv")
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
    if not line_keys:
        wanted = ", ".join(f"{k}={v}" for k, v in select.items())
        raise InputError(
            "no sample line matches --select"
            + (f" ({wanted})" if wanted else "; no parsable lines in the samples")
        )
    env_name, env = _envelope(pris)
    lines_total = len(line_keys)
    fields: list[dict[str, Any]] = []
    for name in order:
        item = stats[name]
        kind = _field_type(item.values)
        spec: dict[str, Any] = {"name": name, "type": kind}
        spec.update(_source(name, kind, item.values, warnings))
        if len(item.values) < lines_total:
            spec["optional"] = True
        if (quote := _quote(kind, item.quoted)) is not None:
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
        "  body: {type: kv, quote_mode: strings}",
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
