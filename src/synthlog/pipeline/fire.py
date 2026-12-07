"""Fire pipeline (Mode 1): render N events of one profile with synthetic activity."""

from __future__ import annotations

import random
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from synthlog.env.lab_default import Device, LabEntities, lab_device
from synthlog.errors import SendError
from synthlog.output.sinks import Sink
from synthlog.pipeline.activity import process_activity, synthetic_activity
from synthlog.profiles.schema import Profile
from synthlog.render.engine import Engine, RenderedEvent


@dataclass
class FireStats:
    device: Device
    total: int = 0
    by_device: dict[str, int] = field(default_factory=dict)
    by_event_type: dict[str, int] = field(default_factory=dict)


def render_events(
    profile: Profile,
    *,
    seed: int,
    start: datetime,
    interval: float,
    count: int,
    representation: str | None = None,
) -> tuple[Device, Iterator[RenderedEvent]]:
    """The lab device and a lazy stream of `count` rendered events.

    Event i happens at start + i*interval + jitter, jitter drawn within one interval.
    The activity also describes a suspicious process on lab host `i`, for profiles that use it.
    """
    rng = random.Random(seed)
    device = lab_device(profile, rng)
    engine = Engine(profile, rng, representation, run={"seed": seed})
    entities = LabEntities(seed)
    step_us = round(interval * 1_000_000)

    def events() -> Iterator[RenderedEvent]:
        for i in range(count):
            jitter = rng.randrange(step_us) if step_us > 0 else 0
            when = start + timedelta(microseconds=i * step_us + jitter)
            host, user = entities.pick(i)
            activity = synthetic_activity(rng)
            # host and process values come from their own generators: the main stream is unchanged
            activity.update(process_activity(random.Random(f"{seed}/process/{i}"), user))
            yield engine.render(device, activity, when, host=host, user=user)

    return device, events()


def render_lines(
    profile: Profile,
    *,
    seed: int,
    start: datetime,
    interval: float,
    count: int,
    representation: str | None = None,
) -> list[str]:
    """Rendered lines only, without sinks or run folders."""
    _, events = render_events(
        profile,
        seed=seed,
        start=start,
        interval=interval,
        count=count,
        representation=representation,
    )
    return [event.line for event in events]


class FireAborted(Exception):
    """Delivery failed part-way; `stats` counts only events the sink accepted."""

    def __init__(self, stats: FireStats, cause: SendError) -> None:
        super().__init__(str(cause))
        self.stats = stats
        self.cause = cause


def run_fire(
    profile: Profile,
    sink: Sink,
    *,
    seed: int,
    start: datetime,
    interval: float,
    count: int,
    representation: str | None = None,
) -> FireStats:
    device, events = render_events(
        profile,
        seed=seed,
        start=start,
        interval=interval,
        count=count,
        representation=representation,
    )
    stats = FireStats(device=device)
    for event in events:
        try:
            sink.write(device.id, event.line)
        except SendError as exc:
            raise FireAborted(stats, exc) from exc
        stats.total += 1
        stats.by_device[device.id] = stats.by_device.get(device.id, 0) + 1
        stats.by_event_type[event.event_type] = stats.by_event_type.get(event.event_type, 0) + 1
    return stats
