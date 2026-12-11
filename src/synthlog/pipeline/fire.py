"""Fire pipeline (Mode 1): render N events of one profile with synthetic activity."""

from __future__ import annotations

import random
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from synthlog.env.lab_default import Device, LabEntities, lab_device, override_source_ip
from synthlog.errors import InputError, SendError
from synthlog.output.sinks import Sink
from synthlog.pipeline.activity import observes_exploit, process_activity, synthetic_activity
from synthlog.pipeline.pacing import Interrupted, Pacer
from synthlog.pipeline.synthetic import SyntheticTally
from synthlog.profiles.schema import Profile
from synthlog.render.engine import Engine, RenderedEvent


@dataclass
class FireStats:
    device: Device
    total: int = 0
    by_device: dict[str, int] = field(default_factory=dict)
    by_event_type: dict[str, int] = field(default_factory=dict)
    edge_case_events: int = 0  # events that carry an edge-case value
    synthetic: SyntheticTally = field(default_factory=SyntheticTally)


def validate_event(profile: Profile, event: str | None) -> None:
    """Raise InputError, listing the valid names, when `event` is not an event type of `profile`."""
    names = [e.name for e in profile.event_types]
    if event is not None and event not in names:
        raise InputError(
            f"unknown event type '{event}' for {profile.id}; available: {', '.join(names)}"
        )


def fire_device(profile: Profile, seed: int, source_ips: Mapping[str, str] | None = None) -> Device:
    """The lab device `render_events` uses for this seed, with `source_ips` (by name) applied."""
    return override_source_ip(lab_device(profile, random.Random(seed)), source_ips)


def render_events(
    profile: Profile,
    *,
    seed: int,
    start: datetime,
    interval: float,
    count: int,
    representation: str | None = None,
    event: str | None = None,
    edge_rate: float = 0.0,
    now: Callable[[], datetime] | None = None,
    source_ips: Mapping[str, str] | None = None,
) -> tuple[Device, Iterator[RenderedEvent]]:
    """The lab device and a lazy stream of `count` rendered events.

    Event i happens at start + i*interval + jitter, jitter drawn within one interval.
    The activity also describes a suspicious process on lab host `i`, for profiles that use it.
    `event` locks the event type; `edge_rate` is the chance per event of an edge-case value.
    Both draw from their own generators, so without them the output is unchanged.
    With `now` (realtime) every event is stamped with the time it is rendered instead.
    `source_ips` (device id or hostname to address) replaces the device's lab `source_ip`.
    """
    rng = random.Random(seed)
    device = override_source_ip(lab_device(profile, rng), source_ips)
    engine = Engine(
        profile,
        rng,
        representation,
        run={"seed": seed},
        event=event,
        edge_rate=edge_rate,
        edge_rng=random.Random(f"{seed}/edge-cases"),
    )
    entities = LabEntities(seed)
    step_us = round(interval * 1_000_000)
    exploit = observes_exploit(profile)

    def events() -> Iterator[RenderedEvent]:
        for i in range(count):
            if now is None:
                jitter = rng.randrange(step_us) if step_us > 0 else 0
                when = start + timedelta(microseconds=i * step_us + jitter)
            else:
                when = now()
            host, user = entities.pick(i)
            activity = synthetic_activity(rng, exploit)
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
    edge_rate: float = 0.0,
) -> list[str]:
    """Rendered lines only, without sinks or run folders."""
    _, events = render_events(
        profile,
        seed=seed,
        start=start,
        interval=interval,
        count=count,
        representation=representation,
        edge_rate=edge_rate,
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
    event: str | None = None,
    edge_rate: float = 0.0,
    pacer: Pacer | None = None,
    source_ips: Mapping[str, str] | None = None,
) -> FireStats:
    """Render `count` events into `sink`; with a `pacer` they are sent in realtime.

    Raises FireAborted when the sink fails and Interrupted on Ctrl+C; both carry the stats.
    """
    device, events = render_events(
        profile,
        seed=seed,
        start=start,
        interval=interval,
        count=count,
        representation=representation,
        event=event,
        edge_rate=edge_rate,
        now=pacer.clock.now if pacer else None,
        source_ips=source_ips,
    )
    stats = FireStats(device=device)

    def send(rendered: RenderedEvent) -> None:
        sink.write(device.id, rendered.line, profile.id)
        stats.total += 1
        stats.by_device[device.id] = stats.by_device.get(device.id, 0) + 1
        stats.by_event_type[rendered.event_type] = (
            stats.by_event_type.get(rendered.event_type, 0) + 1
        )
        stats.edge_case_events += rendered.edge_case is not None
        if rendered.synthetic:
            stats.synthetic.add(profile.id, rendered.synthetic)

    try:
        if pacer is None:
            for rendered in events:
                send(rendered)
        else:
            pacer.run(events, send)
        sink.flush()
    except SendError as exc:
        raise FireAborted(stats, exc) from exc
    except KeyboardInterrupt as exc:
        raise Interrupted(stats) from exc
    return stats
