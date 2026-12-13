"""Render engine: resolves a profile's fields for one event and formats the line."""

from __future__ import annotations

import random
from bisect import bisect
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, tzinfo
from itertools import accumulate
from math import isfinite
from typing import Any

from synthlog.env.lab_default import Device
from synthlog.errors import InputError
from synthlog.profiles.schema import (
    ACTIVITY_PREFIX,
    TEMPLATE_REF_RE,
    EdgeCase,
    EventType,
    Format,
    Profile,
    ValueSpec,
    field_matches,
    nested_specs,
    pool_item_label,
)
from synthlog.render.context import Context, lookup
from synthlog.render.formats import envelope as envelope_format
from synthlog.render.formats.cef import compile_cef
from synthlog.render.formats.csv import CsvItem, format_csv
from synthlog.render.formats.json import JsonItem, format_json
from synthlog.render.formats.kv import compile_kv, to_text
from synthlog.render.formats.leef import compile_leef
from synthlog.render.formats.text import compile_text
from synthlog.render.formats.wazuh_eventchannel import format_wazuh_eventchannel
from synthlog.render.formats.xml import XmlItem, format_xml
from synthlog.render.generators import GenState, compile_generator, generate, tz_from_offset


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
    present: frozenset[str] = frozenset()  # fields this event type really fills in


_Compiled = Callable[[Context, GenState, dict[Any, Any]], Any]
# name, resolver (None: `constant` is the value), constant, optional, omit_prob
_Step = tuple[str, "_Compiled | None", Any, bool, float]


def _cumulative(weights: list[float]) -> tuple[list[float], float] | None:
    """Cumulative weights and their total, as `random.choices` builds them (None if unusable)."""
    cum = list(accumulate(weights))
    if not cum:
        return None
    total = cum[-1] + 0.0
    return (cum, total) if total > 0.0 and isfinite(total) else None


@dataclass
class RenderedEvent:
    event_type: str
    line: str
    values: dict[str, Any] = field(default_factory=dict)
    edge_case: str | None = None  # name of the field an edge-case value replaced
    synthetic: tuple[tuple[str, str], ...] = ()  # (pool, item label) of synthetic items used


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
    present: set[str] = set()
    for spec in profile.fields:
        left_out = (
            event.include is not None
            and not any(field_matches(p, spec.name) for p in event.include)
        ) or any(field_matches(p, spec.name) for p in event.exclude)
        if left_out and not positional:
            continue
        if not left_out:
            present.add(spec.name)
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
    return _Plan(
        event=event,
        output=shown,
        order=_dependency_order(chosen),
        present=frozenset(present),
    )


def _item_attrs(item: Any) -> dict[str, Any]:
    attrs = dict(item.model_extra or {})
    attrs.update(verified=item.verified, weight=item.weight, source=item.source)
    if item.synthetic:  # only set on synthetic items, so other pools are unchanged
        attrs["synthetic"] = True
    return attrs


class Engine:
    """Renders events of one profile in one representation.

    All randomness comes from `rng`; call `render` in a fixed order to get fixed output.

    `event` locks the event type. `edge_rate` (0..1) is the chance per event that one field takes
    a value from the profile's `edge_cases`; that choice has its own `edge_rng`, so the main
    stream of random numbers is the same with or without edge cases.
    """

    def __init__(
        self,
        profile: Profile,
        rng: random.Random,
        representation: str | None = None,
        run: dict[str, Any] | None = None,
        env: dict[str, Any] | None = None,
        event: str | None = None,
        edge_rate: float = 0.0,
        edge_rng: random.Random | None = None,
    ) -> None:
        self.profile = profile
        self.rng = rng
        self.format = self._select_format(profile, representation)
        if self.format.body.type not in ("kv", "csv", "json", "xml", "cef", "leef", "text"):
            raise InputError(f"body type '{self.format.body.type}' is not supported yet")
        self.run = run or {}
        self.env = env if env is not None else {"org.timezone": "UTC"}
        positional = self.format.body.type == "csv"
        self._positional = positional
        self._plans = [_build_plan(profile, e, positional) for e in profile.event_types]
        self._base_plans = len(self._plans)  # plans added by `variant` are never drawn at random
        self._variants: dict[tuple[str, tuple[tuple[str, int], ...]], int] = {}
        self._weights = [e.weight for e in profile.event_types]
        self._plan_cum = _cumulative(self._weights)
        self._counters: dict[tuple[str, str], int] = {}
        self._field_names = frozenset(f.name for f in profile.fields)
        self._tz_cache: dict[str, tzinfo] = {}
        self._pools: dict[
            Any, tuple[list[dict[str, Any]], list[float], tuple[list[float], float] | None]
        ] = {}
        # tracking of synthetic pool items costs nothing unless the profile has any
        self._has_synthetic = any(i.synthetic for items in profile.pools.values() for i in items)
        self._device_dumps: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}
        self._state: GenState | None = None
        self._steps: list[list[_Step]] = []
        self._kv: list[Callable[[dict[str, Any], set[str]], str]] = []
        names = [e.name for e in profile.event_types]
        if event is not None and event not in names:
            raise InputError(
                f"unknown event type '{event}' for {profile.id}; available: {', '.join(names)}"
            )
        self._locked = None if event is None else names.index(event)
        if not 0.0 <= edge_rate <= 1.0:
            raise InputError("edge-case rate must be between 0% and 100%")
        self._edge_rate = edge_rate if profile.edge_cases else 0.0
        self._edge_rng = edge_rng if edge_rng is not None else random.Random(0)
        self._edge_cases = [
            [
                case
                for case in profile.edge_cases
                if case.field in self._written(plan)
                and (case.event_types is None or plan.event.name in case.event_types)
            ]
            for plan in self._plans
        ]
        # the render plan: everything about a field that does not change from event to event
        self._compiled: dict[tuple[int, str], tuple[ValueSpec, _Compiled]] = {}
        self._steps = [self._compile_steps(plan) for plan in self._plans]
        env = self.format.envelope
        self._env_type = env.type
        self._pri_base = env.facility * 8
        self._kv = [self._compile_line(plan) for plan in self._plans]

    def _written(self, plan: _Plan) -> frozenset[str]:
        """Fields that show in a line of this plan: the ones an edge case is of use for.

        A free-text message only has the fields of its template, and those they are built from.
        """
        body = self.format.body
        if body.type != "text" or plan.event.name not in body.templates:
            return plan.present
        specs = {f.name: f.spec for f in plan.order}
        found: set[str] = set()
        pending = [text for kind, text in body.parts(plan.event.name) if kind == "field"]
        while pending:
            name = pending.pop()
            if name in specs and name not in found:
                found.add(name)
                pending.extend(_deps(specs[name]))
        return plan.present & found

    def _compile_line(self, plan: _Plan) -> Callable[[dict[str, Any], set[str]], str]:
        """The body formatter of one plan for the line-built bodies
        (kv, cef, leef, text)."""
        body = self.format.body
        if body.type == "cef":
            return compile_cef(body, [f.name for f in plan.output])
        if body.type == "leef":
            return compile_leef(body, [f.name for f in plan.output])
        if body.type == "text":
            return compile_text(body, plan.event.name)
        if body.type == "kv":
            return compile_kv(body, [(f.name, f.type, f.quote) for f in plan.output])
        return lambda values, omitted: ""  # csv, json and xml are built in `render`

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

    def _zone(self, offset: str) -> tzinfo:
        zone = self._tz_cache.get(offset)
        if zone is None:
            zone = self._tz_cache[offset] = tz_from_offset(offset)
        return zone

    def _local_tz(self, device: Device) -> tzinfo:
        return UTC if self.profile.time.tz == "utc" else self._zone(device.tz_offset)

    def _device_dump(self, device: Device) -> dict[str, Any]:
        """`device.model_dump()`, reused while the device is unchanged."""
        snapshot = dict(device.__dict__)
        cached = self._device_dumps.get(id(device))
        if cached is not None and cached[0] == snapshot:
            return cached[1]
        dump = device.model_dump()
        self._device_dumps[id(device)] = (snapshot, dump)
        return dump

    # --- the render plan: per field, what does not change from event to event ---------------

    def _compile_steps(self, plan: _Plan) -> list[_Step]:
        steps: list[_Step] = []
        for item in plan.order:
            spec = item.spec
            if self._is_constant(spec):
                steps.append((item.name, None, spec.const, item.optional, item.omit_prob))
            else:
                fn = self._compiled_for(spec, item.name)
                steps.append((item.name, fn, None, item.optional, item.omit_prob))
        return steps

    @staticmethod
    def _has_post(spec: ValueSpec) -> bool:
        return (
            spec.map is not None
            or spec.default is not None
            or spec.split is not None
            or bool(spec.omit_empty)
        )

    def _is_constant(self, spec: ValueSpec) -> bool:
        return "const" in spec.model_fields_set and not self._has_post(spec)

    def _compiled_for(self, spec: ValueSpec, name: str) -> _Compiled:
        key = (id(spec), name)
        entry = self._compiled.get(key)
        if entry is None or entry[0] is not spec:
            entry = self._compiled[key] = (spec, self._compile(spec, name))
        return entry[1]

    def _compile(self, spec: ValueSpec, name: str) -> _Compiled:
        """The function that resolves `spec` for one event: `_value` with the choices made."""
        base = self._compile_source(spec, name)
        if not self._has_post(spec):
            return base
        map_, default, split = spec.map, spec.default, spec.split
        omit_empty = spec.omit_empty

        def resolve(ctx: Context, state: GenState, cache: dict[Any, Any]) -> Any:
            value = base(ctx, state, cache)
            if map_ is not None and value is not None:
                value = map_.get(str(value), value)
            if value is None:
                value = default
            if split is not None and isinstance(value, str):
                value = [p.strip() for p in value.split(split) if p.strip()]
            if omit_empty and (value is None or value == ""):
                return _SKIP
            return value

        return resolve

    def _compile_source(self, spec: ValueSpec, name: str) -> _Compiled:
        if "const" in spec.model_fields_set:
            const = spec.const
            return lambda ctx, state, cache: const
        if spec.list_ is not None:
            parts = [self._compile(s, name) for s in spec.list_]

            def build_list(ctx: Context, state: GenState, cache: dict[Any, Any]) -> Any:
                items = (part(ctx, state, cache) for part in parts)
                return [v for v in items if v is not _SKIP]

            return build_list
        if spec.object_ is not None:
            members = [(k, self._compile(s, name)) for k, s in spec.object_.items()]

            def build_object(ctx: Context, state: GenState, cache: dict[Any, Any]) -> Any:
                built = {k: part(ctx, state, cache) for k, part in members}
                return {k: v for k, v in built.items() if v is not _SKIP}

            return build_object
        if spec.from_ is not None:
            root, _, key = spec.from_.partition(".")

            def read(ctx: Context, state: GenState, cache: dict[Any, Any]) -> Any:
                values = ctx.get(root)
                return None if values is None else values.get(key)

            return read
        if spec.gen is not None:
            fast = compile_generator(spec)

            def make(ctx: Context, state: GenState, cache: dict[Any, Any]) -> Any:
                state.field = name
                return generate(spec, state)

            if fast is None:
                return make

            def fast_make(ctx: Context, state: GenState, cache: dict[Any, Any]) -> Any:
                state.field = name
                return fast(state)

            return fast_make
        if spec.pool is not None:
            return self._compile_pool(spec)
        if spec.template is not None:
            return self._compile_template(spec.template)
        options = spec.enum or []
        count = len(options)
        if not count:
            return lambda ctx, state, cache: state.rng.choice(options)
        bits = count.bit_length()

        def choose(ctx: Context, state: GenState, cache: dict[Any, Any]) -> Any:
            getrandbits = state.rng.getrandbits
            r = getrandbits(bits)
            while r >= count:
                r = getrandbits(bits)
            return options[r]

        return choose

    def _compile_template(self, template: str) -> _Compiled:
        parts: list[tuple[str, str]] = []  # (kind, text): lit, activity or event
        position = 0
        for match in TEMPLATE_REF_RE.finditer(template):
            parts.append(("lit", template[position : match.start()]))
            ref = match[1]
            is_activity = ref not in self._field_names and ref.startswith(ACTIVITY_PREFIX)
            parts.append(("activity" if is_activity else "event", ref))
            position = match.end()
        parts.append(("lit", template[position:]))

        def fill(ctx: Context, state: GenState, cache: dict[Any, Any]) -> Any:
            out = []
            for kind, text in parts:
                if kind == "lit":
                    out.append(text)
                elif kind == "activity":
                    out.append(to_text(lookup(ctx, text)))
                else:
                    out.append(to_text(ctx["event"].get(text)))
            return "".join(out)

        return fill

    def _compile_pool(self, spec: ValueSpec) -> _Compiled:
        pool, match, attr = spec.pool, tuple(spec.match.items()), spec.attr or ""
        static_key = (pool, ())

        def pick(ctx: Context, state: GenState, cache: dict[Any, Any]) -> Any:
            if match:
                filters = {}
                for name, ref in match:
                    value = lookup(ctx, ref)
                    if value is not None:  # a missing context value means no filtering
                        filters[name] = str(value)
                key = (pool, tuple(sorted(filters.items())))
            else:
                key = static_key
            if key in cache:
                picked = cache[key]
            else:
                picked = cache[key] = self._draw(key, state.rng)
            return None if picked is None else picked.get(attr)

        return pick

    def _draw(self, key: tuple[Any, Any], rng: random.Random) -> dict[str, Any] | None:
        """One weighted pick from the pool items that pass the filters (None when none do)."""
        entry = self._pools.get(key)
        if entry is None:
            pool, filters = key
            items = [
                attrs
                for attrs in map(_item_attrs, self.profile.pools.get(pool or "", []))
                if all(str(attrs.get(a)) == v for a, v in filters)
            ]
            weights = [a["weight"] for a in items]
            entry = self._pools[key] = (items, weights, _cumulative(weights))
        items, weights, cum = entry
        if not items:
            return None
        if cum is None:  # unusable weights: let `choices` raise as it always did
            return rng.choices(items, weights=weights)[0]
        return items[bisect(cum[0], rng.random() * cum[1], 0, len(items) - 1)]

    def _value(
        self,
        spec: ValueSpec,
        name: str,
        ctx: Context,
        state: GenState,
        pick_cache: dict[Any, Any],
    ) -> Any:
        return self._compiled_for(spec, name)(ctx, state, pick_cache)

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

    def variant(self, event: str, overrides: dict[str, ValueSpec]) -> int:
        """Plan number of `event` with `overrides` laid over its own `set` (Mode 2 `observes`).

        The plan is compiled once and reused; pass the number to `render(plan=...)`. Plans made
        here are never picked at random, so profiles rendered without variants are unchanged.
        """
        key = (event, tuple(sorted((name, id(spec)) for name, spec in overrides.items())))
        found = self._variants.get(key)
        if found is not None:
            return found
        base = next((e for e in self.profile.event_types if e.name == event), None)
        if base is None:
            names = ", ".join(e.name for e in self.profile.event_types)
            raise InputError(
                f"unknown event type '{event}' for {self.profile.id}; available: {names}"
            )
        merged = base.model_copy(update={"set": {**base.set, **overrides}})
        plan = _build_plan(self.profile, merged, self._positional)
        self._plans.append(plan)
        self._steps.append(self._compile_steps(plan))
        self._kv.append(self._compile_line(plan))
        self._edge_cases.append([])
        index = len(self._plans) - 1
        self._variants[key] = index
        return index

    def render(
        self,
        device: Device,
        activity: dict[str, Any],
        when: datetime,
        host: dict[str, Any] | None = None,
        user: dict[str, Any] | None = None,
        plan: int | None = None,
    ) -> RenderedEvent:
        if plan is not None:
            index = plan
        elif self._locked is not None:
            index = self._locked
        elif self._plan_cum is None:
            index = self.rng.choices(range(self._base_plans), weights=self._weights)[0]
        else:
            cum, total = self._plan_cum
            index = bisect(cum, self.rng.random() * total, 0, self._base_plans - 1)
        chosen = self._plans[index]
        if plan is None and chosen.event.mode1:
            activity = {**activity, **chosen.event.mode1}
        values: dict[str, Any] = {}
        ctx: Context = {
            "device": self._device_dump(device),
            "host": host or {},
            "user": user or {},
            "activity": activity,
            "event": values,
            "env": self.env or {},
            "run": self.run or {},
        }
        state = self._state
        if state is None:
            state = self._state = GenState(
                rng=self.rng,
                time=when,
                device_id=device.id,
                local_tz=UTC,
                counters=self._counters,
            )
        state.rng = self.rng
        state.time = when
        state.device_id = device.id
        state.local_tz = self._local_tz(device)
        state.counters = self._counters
        state.local_time = state.utc_time = state.micros = None
        cache: dict[Any, Any] = {}
        omitted: set[str] = set()
        edge = self._draw_edge_case(index)
        edge_field = edge.field if edge is not None else None
        for name, fn, const, optional, omit_prob in self._steps[index]:
            value = const if fn is None else fn(ctx, state, cache)
            if name == edge_field:
                assert edge is not None
                values[name] = edge.value  # dependent fields see it; formatting escapes it
                continue
            if value is _SKIP:
                value = None
            if optional and (value is None or (omit_prob > 0 and self.rng.random() < omit_prob)):
                omitted.add(name)
                value = None
            values[name] = value
        body = self.format.body
        if body.type == "csv":  # positional: an omitted optional field is an empty column
            cells = [CsvItem(f.quote, values[f.name]) for f in chosen.output]
            text = format_csv(body, cells)
        elif body.type == "json" and body.style == "wazuh_eventchannel":
            # an omitted item stays in the list (empty): `%n` of the message counts every item
            cells = [XmlItem(f.name, values[f.name]) for f in chosen.output]
            text = format_wazuh_eventchannel(body, cells)
        elif body.type == "json":
            members = [
                JsonItem(f.name, f.type, values[f.name])
                for f in chosen.output
                if f.name not in omitted
            ]
            text = format_json(body, members)
        elif body.type == "xml":
            cells = [
                XmlItem(f.name, values[f.name]) for f in chosen.output if f.name not in omitted
            ]
            text = format_xml(body, cells)
        else:
            assert body.type in ("kv", "cef", "leef", "text")
            text = self._kv[index](values, omitted)
        env = self.format.envelope
        if self._env_type == "pri":
            self._header_tz(device)  # same checks as the full header, which is not needed here
            line = f"<{self._pri_base + self._severity(ctx, state, cache)}>{text}"
        else:
            line = envelope_format.wrap(
                env,
                self._severity(ctx, state, cache)
                if env.type in ("pri", "rfc3164", "rfc5424")
                else 0,
                text,
                when=when.astimezone(self._header_tz(device)),
                hostname=self._hostname(ctx, state, cache),
                app_name=self._header_value("app_name", ctx, state, cache),
                procid=self._header_value("procid", ctx, state, cache),
                msgid=self._header_value("msgid", ctx, state, cache),
            )
        return RenderedEvent(
            event_type=chosen.event.name,
            line=line,
            values=values,
            edge_case=edge.field if edge else None,
            synthetic=self._synthetic_picks(cache) if self._has_synthetic else (),
        )

    @staticmethod
    def _synthetic_picks(cache: dict[Any, Any]) -> tuple[tuple[str, str], ...]:
        """The synthetic pool items this event drew (the cache holds one pick per pool key)."""
        found = {
            (key[0], pool_item_label(picked))
            for key, picked in cache.items()
            if picked is not None and picked.get("synthetic")
        }
        return tuple(sorted(found))

    def _draw_edge_case(self, plan_index: int) -> EdgeCase | None:
        """With probability `edge_rate` one edge case that fits this event type."""
        if self._edge_rate <= 0 or self._edge_rng.random() >= self._edge_rate:
            return None
        candidates = self._edge_cases[plan_index]
        return self._edge_rng.choice(candidates) if candidates else None

    def _header_tz(self, device: Device) -> tzinfo:
        return UTC if self.format.envelope.timezone == "utc" else self._zone(device.tz_offset)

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
