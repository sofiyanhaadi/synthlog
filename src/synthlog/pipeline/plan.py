"""Dry-run planning: the resolved fire plan plus a few rendered sample lines, no I/O."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime

from synthlog.models.fire import DryRunResult, FirePlan, PlanDevice, PlanPacing, PlanProfile
from synthlog.pipeline.fire import render_events
from synthlog.profiles.schema import Profile


def build_dry_run(
    profile: Profile,
    *,
    target: str,
    target_name: str | None,
    seed: int,
    start: datetime,
    interval: float,
    count: int,
    representation: str,
    samples: int,
    event: str | None = None,
    edge_rate: float = 0.0,
    pacing: PlanPacing | None = None,
    source_ips: Mapping[str, str] | None = None,
) -> DryRunResult:
    """Render the first `min(samples, count)` events. They equal the head of a real run."""
    device, events = render_events(
        profile,
        seed=seed,
        start=start,
        interval=interval,
        count=min(samples, count),
        representation=representation,
        event=event,
        edge_rate=edge_rate,
        source_ips=source_ips,
    )
    plan = FirePlan(
        target=target,
        target_name=target_name,
        profile=PlanProfile(
            id=profile.id,
            revision=profile.revision,
            status=profile.status,
            vendor=profile.vendor,
            product=profile.product,
            log_type=profile.log_type,
        ),
        representation=representation,
        devices=[PlanDevice(id=device.id, hostname=device.hostname, source_ip=device.source_ip)],
        count=count,
        seed=seed,
        start=start.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        interval=interval,
        event=event,
        edge_cases=round(edge_rate * 100, 6) if edge_rate > 0 else None,
        pacing=pacing,
    )
    return DryRunResult(plan=plan, samples=[event.line for event in events])
