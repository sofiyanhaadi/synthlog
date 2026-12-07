"""Render engine: resolves a profile's fields for one event and formats the line."""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, tzinfo
from typing import Any

from synthlog.env.lab_default import Device
from synthlog.errors import InputError
from synthlog.profiles.schema import (
    TEMPLATE_REF_RE,
    EventType,
    Format,
    Profile,
    ValueSpec,
    field_matches,
    nested_specs,
)
from synthlog.render.context import Context, build_context, lookup
from synthlog.render.formats import envelope as envelope_format
from synthlog.render.formats.csv import CsvItem, format_csv
from synthlog.render.formats.json import JsonItem, format_json
from synthlog.render.formats.kv import KvItem, format_kv, to_text
from synthlog.render.formats.wazuh_eventchannel import format_wazuh_eventchannel
from synthlog.render.formats.xml import XmlItem, format_xml
from synthlog.render.generators import GenState, generate, tz_from_offset


@dataclass(frozen=True)
class _Field:
    name: str
    type: str
    optional: bool
    omit_prob: float
    quote: str
    spec: ValueSpec
    internal: bool = False


@dataclass(frozen=True)
class _Plan:
    event: EventType
    output: list[_Field]  # fields in output order
    order: list[_Field]  # the same fields in dependency order


@dataclass
class RenderedEvent:
    event_type: str
    line: str
    values: dict[str, Any] = field(default_factory=dict)


def _deps(spec: ValueSpec) -> set[str]:
    deps: set[str] = set()
    for part in nested_specs(spec):
        deps |= set(TEMPLATE_REF_RE.findall(part.template or ""))
        for ref in [part.from_, *part.match.values()]:
            if ref and ref.startswith("event."):
                deps.add(ref.split(".", 1)[1])
    return deps


def _dependency_order(fields: list[_Field]) -> list[_Field]:
    """Stable topological order: output order, with dependencies moved ahead of users."""
    names = {f.name for f in fields}
    pending = list(fields)
    done: set[str] = set()
    ordered: list[_Field] = []
    while pending:
        for item in pending:
            if not (_deps(item.spec) & names) - done:
                pending.remove(item)
                ordered.append(item)
                done.add(item.name)
                break
        else:
            raise InputError(
                "field references form a cycle among: " + ", ".join(f.name for f in pending)
            )
    return ordered


_BLANK = ValueSpec(const="")
_SKIP: Any = object()  # a nested value left out by `omit_empty`


def _build_plan(profile: Profile, event: EventType, positional: bool = False) -> _Plan:
    """Fields of one event type. In a positional body (CSV) a field an event type leaves out
    stays as an empty column, so every line keeps the same columns."""
    chosen = []
    for spec in profile.fields:
        left_out = (
            event.include is not None
            and not any(field_matches(p, spec.name) for p in event.include)
        ) or any(field_matches(p, spec.name) for p in event.exclude)
        if left_out and not positional:
            continue
        override = event.set.get(spec.name)
        chosen.append(
            _Field(
                name=spec.name,
                type=spec.type,
                optional=spec.optional,
                omit_prob=spec.omit_prob,
                quote=spec.quote,
                spec=_BLANK if left_out else (override if override is not None else spec),
                internal=spec.internal,
            )
        )
    shown = [f for f in chosen if not f.internal]
    return _Plan(event=event, output=shown, order=_dependency_order(chosen))


def _item_attrs(item: Any) -> dict[str, Any]:
    attrs = dict(item.model_extra or {})
    attrs.update(verified=item.verified, weight=item.weight, source=item.source)
    return attrs


class Engine:
    """Renders events of one profile in one representation.

    All randomness comes from `rng`; call `render` in a fixed order to get fixed output.
    """

    def __init__(
        self,
        profile: Profile,
        rng: random.Random,
        representation: str | None = None,
        run: dict[str, Any] | None = None,
        env: dict[str, Any] | None = None,
    ) -> None:
        self.profile = profile
        self.rng = rng
        self.format = self._select_format(profile, representation)
        if self.format.body.type not in ("kv", "csv", "json", "xml"):
            raise InputError(f"body type '{self.format.body.type}' is not supported yet")
        self.run = run or {}
        self.env = env if env is not None else {"org.timezone": "UTC"}
        positional = self.format.body.type == "csv"
        self._plans = [_build_plan(profile, e, positional) for e in profile.event_types]
        self._weights = [e.weight for e in profile.event_types]
        self._counters: dict[tuple[str, str], int] = {}

    @staticmethod
    def _select_format(profile: Profile, representation: str | None) -> Format:
        if representation is None or representation == profile.format.name:
            return profile.format
        for fmt in profile.representations:
            if fmt.name == representation:
                return fmt
        raise InputError(
            f"unknown representation '{representation}'; "
            f"available: {', '.join(profile.representation_names)}"
        )

    def _local_tz(self, device: Device) -> tzinfo:
        return UTC if self.profile.time.tz == "utc" else tz_from_offset(device.tz_offset)

    def _pick(self, spec: ValueSpec, ctx: Context, cache: dict[Any, Any]) -> dict[str, Any] | None:
        filters = {}
        for attr, ref in spec.match.items():
            value = lookup(ctx, ref)
            if value is not None:  # a missing context value means no filtering
                filters[attr] = str(value)
        key = (spec.pool, tuple(sorted(filters.items())))
        if key in cache:
            return cache[key]
        items = [
            attrs
            for attrs in map(_item_attrs, self.profile.pools.get(spec.pool or "", []))
            if all(str(attrs.get(a)) == v for a, v in filters.items())
        ]
        picked = self.rng.choices(items, weights=[a["weight"] for a in items])[0] if items else None
        cache[key] = picked
        return picked

    def _value(
        self,
        spec: ValueSpec,
        name: str,
        ctx: Context,
        state: GenState,
        pick_cache: dict[Any, Any],
    ) -> Any:
        if "const" in spec.model_fields_set:
            value = spec.const
        elif spec.list_ is not None:
            items = (self._value(s, name, ctx, state, pick_cache) for s in spec.list_)
            value = [v for v in items if v is not _SKIP]
        elif spec.object_ is not None:
            members = {
                k: self._value(s, name, ctx, state, pick_cache) for k, s in spec.object_.items()
            }
            value = {k: v for k, v in members.items() if v is not _SKIP}
        elif spec.from_ is not None:
            value = lookup(ctx, spec.from_)
        elif spec.gen is not None:
            state.field = name
            value = generate(spec, state)
        elif spec.pool is not None:
            picked = self._pick(spec, ctx, pick_cache)
            value = None if picked is None else picked.get(spec.attr or "")
        elif spec.template is not None:
            event = ctx["event"]
            value = TEMPLATE_REF_RE.sub(lambda m: to_text(event.get(m[1])), spec.template)
        else:
            value = self.rng.choice(spec.enum or [])
        if spec.map is not None and value is not None:
            value = spec.map.get(str(value), value)
        if value is None:
            value = spec.default
        if spec.split is not None and isinstance(value, str):
            value = [p.strip() for p in value.split(spec.split) if p.strip()]
        if spec.omit_empty and (value is None or value == ""):
            return _SKIP
        return value

    def _severity(self, ctx: Context, state: GenState, cache: dict[Any, Any]) -> int:
        sev = self.format.envelope.severity
        raw = self._value(sev, "severity", ctx, state, cache) if isinstance(sev, ValueSpec) else sev
        try:
            value = int(raw)
        except (TypeError, ValueError):
            raise InputError(f"envelope severity resolved to '{raw}', expected 0-7") from None
        if not 0 <= value <= 7:
            raise InputError(f"envelope severity resolved to {value}, expected 0-7")
        return value

    def render(
        self,
        device: Device,
        activity: dict[str, Any],
        when: datetime,
        host: dict[str, Any] | None = None,
        user: dict[str, Any] | None = None,
    ) -> RenderedEvent:
        plan = self.rng.choices(self._plans, weights=self._weights)[0]
        values: dict[str, Any] = {}
        ctx = build_context(
            device=device.model_dump(),
            activity=activity,
            event=values,
            env=self.env,
            run=self.run,
            host=host,
            user=user,
        )
        state = GenState(
            rng=self.rng,
            time=when,
            device_id=device.id,
            local_tz=self._local_tz(device),
            counters=self._counters,
        )
        cache: dict[Any, Any] = {}
        omitted: set[str] = set()
        for item in plan.order:
            value = self._value(item.spec, item.name, ctx, state, cache)
            if value is _SKIP:
                value = None
            if item.optional and (
                value is None or (item.omit_prob > 0 and self.rng.random() < item.omit_prob)
            ):
                omitted.add(item.name)
                value = None
            values[item.name] = value
        body = self.format.body
        if body.type == "csv":  # positional: an omitted optional field is an empty column
            cells = [CsvItem(f.quote, values[f.name]) for f in plan.output]
            text = format_csv(body, cells)
        elif body.type == "json" and body.style == "wazuh_eventchannel":
            # an omitted item stays in the list (empty): `%n` of the message counts every item
            cells = [XmlItem(f.name, values[f.name]) for f in plan.output]
            text = format_wazuh_eventchannel(body, cells)
        elif body.type == "json":
            members = [
                JsonItem(f.name, f.type, values[f.name])
                for f in plan.output
                if f.name not in omitted
            ]
            text = format_json(body, members)
        elif body.type == "xml":
            cells = [XmlItem(f.name, values[f.name]) for f in plan.output if f.name not in omitted]
            text = format_xml(body, cells)
        else:
            assert body.type == "kv"
            items = [
                KvItem(f.name, f.type, f.quote, values[f.name])
                for f in plan.output
                if f.name not in omitted
            ]
            text = format_kv(body, items)
        env = self.format.envelope
        line = envelope_format.wrap(
            env,
            self._severity(ctx, state, cache) if env.type in ("pri", "rfc3164", "rfc5424") else 0,
            text,
            when=when.astimezone(self._header_tz(device)),
            hostname=self._hostname(ctx, state, cache),
            app_name=self._header_value("app_name", ctx, state, cache),
            procid=self._header_value("procid", ctx, state, cache),
            msgid=self._header_value("msgid", ctx, state, cache),
        )
        return RenderedEvent(event_type=plan.event.name, line=line, values=values)

    def _header_tz(self, device: Device) -> tzinfo:
        return UTC if self.format.envelope.timezone == "utc" else tz_from_offset(device.tz_offset)

    def _hostname(self, ctx: Context, state: GenState, cache: dict[Any, Any]) -> str:
        spec = self.format.envelope.hostname
        if self.format.envelope.type not in ("rfc3164", "rfc5424"):
            return ""
        if spec is None:
            return to_text(lookup(ctx, "device.hostname"))
        return to_text(self._value(spec, "hostname", ctx, state, cache))

    def _header_value(self, name: str, ctx: Context, state: GenState, cache: dict[Any, Any]) -> str:
        """An rfc5424 header field (app_name, procid, msgid); empty when unset."""
        spec: ValueSpec | None = getattr(self.format.envelope, name)
        if self.format.envelope.type != "rfc5424" or spec is None:
            return ""
        return to_text(self._value(spec, name, ctx, state, cache))
