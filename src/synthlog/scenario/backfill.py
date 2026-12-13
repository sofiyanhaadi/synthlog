"""Backfill rendering: the timeline through the router and the render engine.

Each occurrence of an activity is rendered once per observation the router gives it, with the
event type of the observing profile and that observation's `set` overrides on top. Every device
that records an occurrence gets the same time, addresses and ports (the context is built from
the activity, not from the device). One engine per profile renders all its events, so counters
and random choices continue from line to line, in timeline order.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from synthlog.models.environment import Host
from synthlog.output.sinks import Sink
from synthlog.pipeline.synthetic import SyntheticTally
from synthlog.profiles.loader import LoadedProfile
from synthlog.render.engine import Engine
from synthlog.scenario.context import ScenarioContext
from synthlog.scenario.router import Observation, RouteResult
from synthlog.scenario.timeline import TimelineItem

Routes = dict[tuple[str, int], RouteResult]


@dataclass
class BackfillStats:
    total: int = 0
    by_device: dict[str, int] = field(default_factory=dict)
    by_event_type: dict[str, int] = field(default_factory=dict)
    by_step: dict[str, int] = field(default_factory=dict)  # steps and red herrings only
    by_label: dict[str, int] = field(default_factory=dict)
    profiles: set[str] = field(default_factory=set)
    synthetic: SyntheticTally = field(default_factory=SyntheticTally)
    # For GROUND_TRUTH.md: what each step or red herring wrote, and which lines used synthetic
    # pool entries (event id, profile, pool, entry label) or are detection alerts (id by step).
    traces: dict[str, MomentTrace] = field(default_factory=dict)
    synthetic_events: list[tuple[str, str, str, str]] = field(default_factory=list)
    alerts: list[tuple[str, str, str, str]] = field(
        default_factory=list
    )  # id, step, observer, profile


@dataclass
class MomentTrace:
    """The log lines of one step or red herring."""

    first: str
    last: str
    lines: int = 0
    observers: set[str] = field(default_factory=set)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


class Backfill:
    """Renders timeline items into a sink and a manifest writer."""

    def __init__(
        self,
        *,
        scenario_id: str,
        seed: int,
        context: ScenarioContext,
        profiles: dict[str, LoadedProfile],
        routes: Routes,
        sink: Sink,
        manifest: Callable[[dict[str, Any]], None],
    ) -> None:
        self.seed = seed
        self.scenario_id = scenario_id
        self.context = context
        self.profiles = profiles
        self.routes = routes
        self.sink = sink
        self.manifest = manifest
        self.stats = BackfillStats()
        self._engines: dict[str, Engine] = {}
        self._hosts: dict[str, Host] = {h.name.lower(): h for h in context.env.hosts}
        self._devices = {d.id: d for d in context.env.devices}

    def _engine(self, profile_id: str) -> Engine:
        engine = self._engines.get(profile_id)
        if engine is None:
            engine = self._engines[profile_id] = Engine(
                self.profiles[profile_id].profile,
                random.Random(f"{self.seed}/engine/{profile_id}"),
                run={"seed": self.seed, "scenario": self.scenario_id},
                env=self.context.engine_env,
            )
        return engine

    def _emit(
        self, item: TimelineItem, *, device: str, observer: str, profile: str | None
    ) -> dict[str, Any]:
        stats = self.stats
        stats.total += 1
        stats.by_device[device] = stats.by_device.get(device, 0) + 1
        stats.by_label[item.label] = stats.by_label.get(item.label, 0) + 1
        event_id = f"evt-{stats.total:06d}"
        if item.step is not None:
            stats.by_step[item.step] = stats.by_step.get(item.step, 0) + 1
            trace = stats.traces.get(item.step)
            if trace is None:
                trace = stats.traces[item.step] = MomentTrace(first=event_id, last=event_id)
            trace.last = event_id
            trace.lines += 1
            trace.observers.add(observer)
        return {
            "id": event_id,
            "timestamp": _stamp(item.time),
            "device": device,
            "observer": observer,
            "profile": profile,
            "step": item.step,
            "label": item.label,
            "mitre": list(item.mitre),
            "expect": list(item.expect),
        }

    def run(self, items: list[TimelineItem]) -> BackfillStats:
        for item in items:
            self.render(item)
        self.sink.flush()
        return self.stats

    def render(self, item: TimelineItem) -> None:
        """One timeline item into the sink and the manifest (the realtime run paces these)."""
        if item.raw is not None:
            self._raw(item, *item.raw)
        else:
            self._activity(item)

    def _raw(self, item: TimelineItem, device: str, line: str) -> None:
        entry = self._emit(item, device=device, observer=device, profile=None)
        self.sink.write(device, line, "raw")
        self.stats.by_event_type["raw"] = self.stats.by_event_type.get("raw", 0) + 1
        self.manifest(
            {**entry, "event_type": "raw", "activity": "raw", "activity_index": item.index}
        )

    def _activity(self, item: TimelineItem) -> None:
        activity = item.activity
        assert activity is not None
        route = self.routes[item.route_key]
        for obs in route.observations:
            self._observation(item, obs)
        if item.occurrence == 0:  # a detection alert is raised once per activity
            for obs in route.alerts:
                event_id = self._observation(item, obs)
                assert item.step is not None
                self.stats.alerts.append((event_id, item.step, obs.observer, obs.profile_id))

    def _observation(self, item: TimelineItem, obs: Observation) -> str:
        activity = item.activity
        assert activity is not None
        profile = self.profiles[obs.profile_id].profile
        engine = self._engine(obs.profile_id)
        ctx = self.context
        context_activity = ctx.activity(activity, obs.outcome, item.key)
        host_ctx: dict[str, Any] | None = None
        user_ctx: dict[str, Any] | None = None
        if obs.device is not None:
            env_device = self._devices[obs.device]
            context_activity.update(ctx.interfaces(env_device, context_activity))
            context_activity.update(ctx.connection(env_device, context_activity, item.key))
            device = ctx.device(env_device, profile)
            sink_id = obs.device
        else:
            host = self._hosts[(obs.host or "").lower()]
            assert obs.agent is not None
            device = ctx.host_device(host, obs.agent, profile)
            sink_id = device.id
            subject = getattr(activity, "user", None) or getattr(activity, "actor", None)
            host_ctx, user_ctx = ctx.host_and_user(host, subject)
        plan = engine.variant(obs.event_type, obs.set)
        rendered = engine.render(
            device, context_activity, item.time, host=host_ctx, user=user_ctx, plan=plan
        )
        entry = self._emit(item, device=sink_id, observer=obs.observer, profile=profile.id)
        self.sink.write(sink_id, rendered.line, profile.id)
        stats = self.stats
        stats.profiles.add(profile.id)
        stats.by_event_type[f"{profile.id}:{rendered.event_type}"] = (
            stats.by_event_type.get(f"{profile.id}:{rendered.event_type}", 0) + 1
        )
        entry.update(
            event_type=rendered.event_type,
            activity=activity.type,
            activity_index=item.index,
            occurrence=item.occurrence,
            outcome=obs.outcome,
        )
        if rendered.synthetic:
            stats.synthetic.add(profile.id, rendered.synthetic)
            entry["synthetic"] = [f"{pool}/{label}" for pool, label in rendered.synthetic]
            for pool, label in rendered.synthetic:
                stats.synthetic_events.append((entry["id"], profile.id, pool, label))
        self.manifest(entry)
        return entry["id"]
