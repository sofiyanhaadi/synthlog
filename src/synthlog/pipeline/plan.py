"""Dry-run planning: the resolved fire plan plus a few rendered sample lines, no I/O."""

from __future__ import annotations

from datetime import UTC, datetime

from synthlog.models.fire import DryRunResult, FirePlan, PlanDevice, PlanProfile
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
) -> DryRunResult:
    """Render the first `min(samples, count)` events. They equal the head of a real run."""
    device, events = render_events(
        profile,
        seed=seed,
        start=start,
        interval=interval,
        count=min(samples, count),
        representation=representation,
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
    )
    return DryRunResult(plan=plan, samples=[event.line for event in events])
