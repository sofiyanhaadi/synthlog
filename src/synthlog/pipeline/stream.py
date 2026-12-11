"""Stream pipeline (Mode 1): render a weighted mix of profiles.

Every random choice has its own generator derived from the seed (device, mix order, timing,
and one per source), so a source never disturbs another and a stream is repeatable.
"""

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

BLOCK = 1000  # the mix is exact over every block of this many events


@dataclass(frozen=True)
class SourcePlan:
    """A stream source with its profile loaded."""

    label: str  # profile id, plus `@device` when the stream names one
    profile: Profile
    representation: str
    weight: float
    device_name: str | None = None
    event: str | None = None
    source_ip: str | None = None  # the stream file's `source_ip` for the device


@dataclass
class SourceStats:
    events: int = 0
    by_event_type: dict[str, int] = field(default_factory=dict)
    edge_case_events: int = 0


@dataclass
class StreamStats:
    devices: dict[str, Device]  # by device id
    total: int = 0
    by_source: dict[str, SourceStats] = field(default_factory=dict)
    by_device: dict[str, int] = field(default_factory=dict)
    synthetic: SyntheticTally = field(default_factory=SyntheticTally)

    @property
    def by_event_type(self) -> dict[str, int]:
        """`<source label>:<event type>` to count."""
        return {
            f"{label}:{name}": n
            for label, stats in self.by_source.items()
            for name, n in stats.by_event_type.items()
        }

    @property
    def edge_case_events(self) -> int:
        return sum(s.edge_case_events for s in self.by_source.values())


class StreamAborted(Exception):
    """Delivery failed part-way; `stats` counts only events the sink accepted."""

    def __init__(self, stats: StreamStats, cause: SendError) -> None:
        super().__init__(str(cause))
        self.stats = stats
        self.cause = cause


def _block_counts(weights: list[float]) -> list[int]:
    """How many of each BLOCK events go to each source (largest remainder, so they sum up)."""
    total = sum(weights)
    exact = [w / total * BLOCK for w in weights]
    counts = [int(x) for x in exact]
    by_remainder = sorted(range(len(weights)), key=lambda i: (counts[i] - exact[i], i))
    for i in by_remainder[: BLOCK - sum(counts)]:
        counts[i] += 1
    return counts


def mix_order(weights: list[float], count: int, rng: random.Random) -> Iterator[int]:
    """Source index of each of `count` events: shuffled blocks that match the weights exactly.

    Over any whole block the shares equal the weights to within one event; a source whose
    share is below 1 in 1000 may not appear at all.
    """
    counts = _block_counts(weights)
    produced = 0
    while produced < count:
        block = [i for i, n in enumerate(counts) for _ in range(n)]
        rng.shuffle(block)
        take = block[: count - produced]
        yield from take
        produced += len(take)


@dataclass
class _Lane:
    plan: SourcePlan
    device: Device
    engine: Engine
    rng: random.Random


def _device_key(plan: SourcePlan) -> str:
    return plan.device_name or f"{plan.profile.vendor}/{plan.profile.product}"


def _explicit_ips(sources: list[SourcePlan]) -> dict[str, str]:
    """The `source_ip` the stream file gives each device; sources of a device must agree."""
    found: dict[str, str] = {}
    for plan in sources:
        if plan.source_ip is None:
            continue
        key = _device_key(plan)
        if found.setdefault(key, plan.source_ip) != plan.source_ip:
            raise InputError(
                f"device '{key}' has two source_ip values in the stream "
                f"({found[key]} and {plan.source_ip})"
            )
    return found


def _device_for(
    plan: SourcePlan,
    seed: int,
    known: dict[str, tuple[tuple[str, str], Device]],
    explicit: Mapping[str, str] | None = None,
    source_ips: Mapping[str, str] | None = None,
) -> Device:
    """The device of a source; sources of one product family (or one named device) share it.

    Its address is the stream's `source_ip` if given, else the one `source_ips` (by name) lists,
    else the lab default.
    """
    family = (plan.profile.vendor, plan.profile.product)
    key = _device_key(plan)
    if key in known:
        if known[key][0] != family:
            raise InputError(
                f"device '{key}' is used by profiles of different products "
                f"({known[key][0][1]} and {family[1]})"
            )
        return known[key][1]
    device = lab_device(plan.profile, random.Random(f"{seed}/device/{key}"), plan.device_name)
    override_source_ip(device, source_ips)
    if explicit and key in explicit:
        device.source_ip = explicit[key]
    known[key] = (family, device)
    return device


def stream_devices(
    sources: list[SourcePlan], seed: int, source_ips: Mapping[str, str] | None = None
) -> dict[str, Device]:
    """The devices `render_stream` builds for these sources, by device id."""
    known: dict[str, tuple[tuple[str, str], Device]] = {}
    explicit = _explicit_ips(sources)
    for plan in sources:
        _device_for(plan, seed, known, explicit, source_ips)
    return {device.id: device for _, device in known.values()}


def render_stream(
    sources: list[SourcePlan],
    *,
    seed: int,
    start: datetime,
    interval: float,
    count: int,
    edge_rate: float = 0.0,
    now: Callable[[], datetime] | None = None,
    source_ips: Mapping[str, str] | None = None,
) -> tuple[dict[str, Device], Iterator[tuple[SourcePlan, Device, RenderedEvent]]]:
    """The devices of the stream and a lazy sequence of `count` events with their source.

    Event i happens at start + i*interval + jitter, jitter drawn within one interval, like
    `fire`. Hosts and users cycle through the lab as in `fire`. With `now` (realtime) every
    event is stamped with the time it is rendered instead. `source_ips` (device id or hostname
    to address) replaces the lab `source_ip` of the devices; a source's own `source_ip` wins.
    """
    known: dict[str, tuple[tuple[str, str], Device]] = {}
    lanes: list[_Lane] = []
    explicit = _explicit_ips(sources)
    for index, plan in enumerate(sources):
        device = _device_for(plan, seed, known, explicit, source_ips)
        rng = random.Random(f"{seed}/source/{index}")
        engine = Engine(
            plan.profile,
            rng,
            plan.representation,
            run={"seed": seed},
            event=plan.event,
            edge_rate=edge_rate,
            edge_rng=random.Random(f"{seed}/source/{index}/edge-cases"),
        )
        lanes.append(_Lane(plan, device, engine, rng))
    devices = {device.id: device for _, device in known.values()}
    mix = random.Random(f"{seed}/stream/mix")
    clock = random.Random(f"{seed}/stream/time")
    entities = LabEntities(seed)
    step_us = round(interval * 1_000_000)

    def events() -> Iterator[tuple[SourcePlan, Device, RenderedEvent]]:
        order = mix_order([s.weight for s in sources], count, mix)
        for i, index in enumerate(order):
            lane = lanes[index]
            if now is None:
                jitter = clock.randrange(step_us) if step_us > 0 else 0
                when = start + timedelta(microseconds=i * step_us + jitter)
            else:
                when = now()
            host, user = entities.pick(i)
            activity = synthetic_activity(lane.rng, observes_exploit(lane.plan.profile))
            activity.update(process_activity(random.Random(f"{seed}/process/{i}"), user))
            yield (
                lane.plan,
                lane.device,
                lane.engine.render(lane.device, activity, when, host=host, user=user),
            )

    return devices, events()


def run_stream(
    sources: list[SourcePlan],
    sink: Sink,
    *,
    seed: int,
    start: datetime,
    interval: float,
    count: int,
    edge_rate: float = 0.0,
    pacer: Pacer | None = None,
    source_ips: Mapping[str, str] | None = None,
) -> StreamStats:
    """Render `count` events into `sink`; with a `pacer` they are sent in realtime.

    Raises StreamAborted when the sink fails and Interrupted on Ctrl+C; both carry the stats.
    """
    devices, events = render_stream(
        sources,
        seed=seed,
        start=start,
        interval=interval,
        count=count,
        edge_rate=edge_rate,
        now=pacer.clock.now if pacer else None,
        source_ips=source_ips,
    )
    stats = StreamStats(devices=devices)

    def send(item: tuple[SourcePlan, Device, RenderedEvent]) -> None:
        plan, device, rendered = item
        sink.write(device.id, rendered.line, plan.profile.id)
        stats.total += 1
        stats.by_device[device.id] = stats.by_device.get(device.id, 0) + 1
        source = stats.by_source.setdefault(plan.label, SourceStats())
        source.events += 1
        source.by_event_type[rendered.event_type] = (
            source.by_event_type.get(rendered.event_type, 0) + 1
        )
        source.edge_case_events += rendered.edge_case is not None
        if rendered.synthetic:
            stats.synthetic.add(plan.label, rendered.synthetic)

    try:
        if pacer is None:
            for item in events:
                send(item)
        else:
            pacer.run(events, send)
        sink.flush()
    except SendError as exc:
        raise StreamAborted(stats, exc) from exc
    except KeyboardInterrupt as exc:
        raise Interrupted(stats) from exc
    return stats
