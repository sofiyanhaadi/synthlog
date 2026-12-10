"""Background noise (SPEC 4.4.5): events at a rate, drawn from the environment.

Each `background` item of a scenario becomes a list of timeline items:

- When: the rate is a pattern from `pipeline.patterns` (`steady`, or `diurnal` with its peak at
  13:00 in the organization's time zone). Event k (from 0) is placed where the cumulative event
  count of the pattern reaches `k + u`, with `u` drawn uniformly from [0, 1) by a generator
  seeded with (run seed, "background", item index). One event in every unit stretch of the
  curve, at a random place in it, so the count over the window is the integral of the rate
  rounded to a whole number, whatever the seed. Times are floored to whole milliseconds, which
  keeps them inside the window. Adding, removing or reordering steps does not change a
  background item; only the item's own position in the `background` list does.
- What: addresses, hosts and users come from the environment, drawn by a second generator seeded
  the same way. `net.connection` goes from a host of the source segment (else an address in its
  cidr) to an address in the destination cidr, to port 443 (four in five) or 80, allowed.
  `auth.logon` is a successful logon of a host with the role, by its owner (else a user of the
  environment), type 2 (four in five) or 3. Addresses the steps and red herrings use are never
  drawn, so noise cannot be mistaken for the attack. The network address and the broadcast
  address of a cidr are not drawn either.
- Which devices record it: the router, as for any activity. `net.connection` is the same for
  every event of an item, so it is routed once; `auth.logon` is routed once per host.

Only `net.connection` and `auth.logon` are generated. Other activity types are accepted by the
schema and skipped with a warning.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv4Network, ip_network
from typing import Any

from synthlog.models.environment import EnvironmentFile, Host
from synthlog.pipeline.patterns import Pattern
from synthlog.scenario.activity import AuthLogon, Endpoint, NetConnection
from synthlog.scenario.backfill import Routes
from synthlog.scenario.router import Router
from synthlog.scenario.schema import BackgroundItem, Scenario
from synthlog.scenario.timeline import TimelineItem

SUPPORTED = ("net.connection", "auth.logon")
PEAK_LOCAL_HOUR = 13.0  # diurnal: busiest at this hour of the organization's day
WARN_EVENTS = 100_000  # more background events than this in a run gets a warning
SHARE_443 = 0.8  # net.connection: share of connections to port 443, the rest to 80
SHARE_TYPE_2 = 0.8  # auth.logon: share of interactive (type 2) logons, the rest are type 3
_ATTEMPTS = 64


def offset_minutes(text: str) -> int:
    """`+0700` (as `ScenarioContext.tz_offset` writes it) to minutes."""
    sign = -1 if text.startswith("-") else 1
    return sign * (int(text[1:3]) * 60 + int(text[3:5]))


def pattern_for(item: BackgroundItem, start: datetime, tz_minutes: int) -> Pattern:
    """The rate pattern of an item. Diurnal: the peak is `PEAK_LOCAL_HOUR` local, as UTC hours."""
    if item.pattern == "steady":
        return Pattern("steady", item.per_second)
    moment = start.astimezone(UTC)
    start_tod = moment.hour * 3600 + moment.minute * 60 + moment.second + moment.microsecond / 1e6
    peak_utc = (PEAK_LOCAL_HOUR - tz_minutes / 60) % 24
    return Pattern("diurnal", item.per_second, peak_hour=peak_utc, start_tod=start_tod)


def expected_events(item: BackgroundItem, scenario: Scenario, tz_minutes: int) -> float:
    """What the rate asks for over the scenario: the integral of the pattern."""
    return pattern_for(item, scenario.start, tz_minutes).cumulative(scenario.duration_seconds)


def arrival_offsets(pattern: Pattern, duration: float, rng: random.Random) -> list[float]:
    """Seconds after the start (whole milliseconds) of each event, in time order."""
    total = pattern.cumulative(duration)
    offsets: list[float] = []
    k = 0
    while True:
        target = k + rng.random()
        if target >= total:
            return offsets
        moment = target / pattern.base if pattern.name == "steady" else None
        if moment is None:
            moment = pattern.time_of(target, duration)
        offsets.append(math.floor(moment * 1000) / 1000)
        k += 1


def scenario_addresses(scenario: Scenario, env: EnvironmentFile) -> set[IPv4Address]:
    """Every address the steps and red herrings use (hosts they name count by their address)."""
    hosts = {h.name.lower(): h for h in env.hosts}
    found: set[IPv4Address] = set()

    def add(value: Any) -> None:
        if isinstance(value, Endpoint):
            if value.ip is not None:
                found.add(value.ip)
            elif value.host is not None and value.host.lower() in hosts:
                found.add(IPv4Address(hosts[value.host.lower()].ip))

    for moment in [*scenario.steps, *scenario.red_herrings]:
        for activity in moment.activities:
            add(getattr(activity, "src", None))
            add(getattr(activity, "dst", None))
            source_ip = getattr(activity, "source_ip", None)
            if source_ip is not None:
                found.add(source_ip)
            host = hosts.get(str(getattr(activity, "host", "")).lower())
            if host is not None:
                found.add(IPv4Address(host.ip))
    return found


def _pick_address(
    network: IPv4Network, rng: random.Random, excluded: set[IPv4Address]
) -> IPv4Address:
    size = network.num_addresses
    low, high = (1, size - 2) if size > 2 else (0, size - 1)
    for _ in range(_ATTEMPTS):
        address = network[rng.randint(low, high)]
        if address not in excluded:
            return address
    for offset in range(low, high + 1):  # a crowded network: the first free address
        if network[offset] not in excluded:
            return network[offset]
    return network[low]


@dataclass
class BackgroundPlan:
    items: list[TimelineItem] = field(default_factory=list)
    routes: Routes = field(default_factory=dict)
    summary: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped: int = 0  # items of an activity type that is not generated

    @property
    def events(self) -> int:
        return sum(entry["events"] for entry in self.summary)


class _Picker:
    """Draws the activity of one background item."""

    def __init__(
        self,
        item: BackgroundItem,
        index: int,
        env: EnvironmentFile,
        router: Router,
        excluded: set[IPv4Address],
    ) -> None:
        self.item = item
        self.index = index
        self.excluded = excluded
        self.networks = {s.name: ip_network(s.cidr) for s in env.segments}
        self.users = [u.name for u in env.users]
        self.hosts: list[Host] = []
        self.src_hosts: list[Host] = []
        self.problem: str | None = None
        if item.activity == "net.connection":
            name = item.segments[0][1]
            self.src_hosts = [
                h for h in env.hosts if router.segment(Endpoint(host=h.name), "") == name
            ]
        else:
            role = (item.role or "").lower()
            self.hosts = [h for h in env.hosts if (h.role or "").lower() == role]
            if not self.users and any(not h.owner for h in self.hosts):
                self.problem = "a host has no owner and the environment has no users to log on as"

    def activity(self, rng: random.Random) -> tuple[Any, str]:
        """(activity, route id) for one event."""
        item = self.item
        if item.activity == "net.connection":
            src_name, dst_name = (name for _field, name in item.segments)
            if self.src_hosts:
                src = Endpoint(host=rng.choice(self.src_hosts).name)
            else:
                src = Endpoint(ip=_pick_address(self.networks[src_name], rng, self.excluded))
            dst = Endpoint(ip=_pick_address(self.networks[dst_name], rng, self.excluded))
            port = 443 if rng.random() < SHARE_443 else 80
            activity = NetConnection(
                type="net.connection", src=src, dst=dst, port=port, outcome="allowed"
            )
            return activity, f"bg{self.index}"
        host = rng.choice(self.hosts)
        user = host.owner or rng.choice(self.users)
        logon_type = 2 if rng.random() < SHARE_TYPE_2 else 3
        logon = AuthLogon(
            type="auth.logon", host=host.name, user=user, logon_type=logon_type, outcome="success"
        )
        return logon, f"bg{self.index}/{host.name}"

    def samples(self) -> list[tuple[Any, str]]:
        """One activity per route the item can take (for routing without drawing events)."""
        item = self.item
        if item.activity == "net.connection":
            return [self.activity(random.Random(f"sample/{self.index}"))]
        out = []
        for host in self.hosts:
            user = host.owner or (self.users[0] if self.users else "user")
            logon = AuthLogon(type="auth.logon", host=host.name, user=user, outcome="success")
            out.append((logon, f"bg{self.index}/{host.name}"))
        return out


def _route(
    picker: _Picker, router: Router, plan: BackgroundPlan, index: int
) -> list[tuple[Any, str]]:
    """Route one sample per route of the item into the plan; warnings once per item."""
    samples = picker.samples()
    seen: set[str] = set()
    for activity, route_id in samples:
        result = router.route(activity, f"background.{index}")
        plan.routes[(route_id, 0)] = result
        for warning in result.warnings:
            if warning not in seen:
                seen.add(warning)
                plan.warnings.append(warning)
    return samples


def _unsupported(index: int, item: BackgroundItem) -> str:
    return (
        f"background.{index}: {item.activity} is not generated as background (only "
        f"{', '.join(SUPPORTED)} are); the item is skipped"
    )


def volume_warning(total: float) -> str | None:
    if total <= WARN_EVENTS:
        return None
    return (
        f"background: about {round(total):,} events are asked for, above {WARN_EVENTS:,}; the "
        "run may take long and use much memory and disk (lower a rate or the duration)"
    )


def build_background(
    scenario: Scenario, env: EnvironmentFile, router: Router, seed: int, tz_minutes: int
) -> BackgroundPlan:
    """The background events of a scenario, and how each item's rate came out."""
    plan = BackgroundPlan()
    excluded = scenario_addresses(scenario, env)
    duration = scenario.duration_seconds
    total = 0.0
    for index, item in enumerate(scenario.background):
        pattern = pattern_for(item, scenario.start, tz_minutes)
        expected = pattern.cumulative(duration)
        entry: dict[str, Any] = {
            "item": index,
            "activity": item.activity,
            "pattern": item.pattern,
            "rate": item.rate,
            "rate_per_second": item.per_second,
            "expected_events": round(expected, 3),
            "events": 0,
            "measured_rate_per_second": 0.0,
            "skipped": False,
        }
        plan.summary.append(entry)
        if item.activity not in SUPPORTED:
            entry["skipped"] = True
            plan.skipped += 1
            plan.warnings.append(_unsupported(index, item))
            continue
        total += expected
        picker = _Picker(item, index, env, router, excluded)
        if picker.problem:
            entry["skipped"] = True
            plan.skipped += 1
            plan.warnings.append(f"background.{index}: {picker.problem}; the item is skipped")
            continue
        _route(picker, router, plan, index)
        times = arrival_offsets(pattern, duration, random.Random(f"{seed}/background/{index}"))
        picks = random.Random(f"{seed}/background/{index}/entities")
        for occurrence, offset in enumerate(times):
            activity, route_id = picker.activity(picks)
            plan.items.append(
                TimelineItem(
                    time=scenario.start + timedelta(seconds=offset),
                    step=None,
                    label="background",
                    mitre=(),
                    expect=(),
                    index=index,
                    occurrence=occurrence,
                    activity=activity,
                    route_id=route_id,
                )
            )
        entry["events"] = len(times)
        entry["measured_rate_per_second"] = round(len(times) / duration, 6)
    plan.items.sort(key=lambda i: i.time)  # stable: ties keep the item order
    warning = volume_warning(total)
    if warning:
        plan.warnings.append(warning)
    return plan


@dataclass
class BackgroundPreview:
    """What `scenario check` says about background, without drawing the events."""

    rows: list[dict[str, Any]] = field(default_factory=list)
    routes: Routes = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def preview_background(
    scenario: Scenario, env: EnvironmentFile, router: Router, tz_minutes: int
) -> BackgroundPreview:
    """Per item: expected events and routing, and the warnings `run` would give."""
    preview = BackgroundPreview()
    plan = BackgroundPlan()
    excluded = scenario_addresses(scenario, env)
    total = 0.0
    for index, item in enumerate(scenario.background):
        expected = expected_events(item, scenario, tz_minutes)
        row: dict[str, Any] = {
            "item": index,
            "activity": item.activity,
            "pattern": item.pattern,
            "rate": item.rate,
            "expected_events": round(expected),
            "observers": [],
            "skipped": False,
        }
        preview.rows.append(row)
        if item.activity not in SUPPORTED:
            row["skipped"] = True
            plan.warnings.append(_unsupported(index, item))
            continue
        total += expected
        picker = _Picker(item, index, env, router, excluded)
        if picker.problem:
            row["skipped"] = True
            plan.warnings.append(f"background.{index}: {picker.problem}; the item is skipped")
            continue
        samples = _route(picker, router, plan, index)
        observers: list[str] = []
        for _activity, route_id in samples:
            for obs in plan.routes[(route_id, 0)].observations:
                text = f"{obs.observer} ({obs.profile_id})"
                if text not in observers:
                    observers.append(text)
        row["observers"] = observers
    warning = volume_warning(total)
    if warning:
        plan.warnings.append(warning)
    preview.warnings = plan.warnings
    preview.routes = plan.routes
    return preview
