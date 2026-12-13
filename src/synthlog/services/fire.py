"""Fire service: render events of one profile to a sink and record the run."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from synthlog import __version__
from synthlog.config import load_config
from synthlog.errors import InputError, RunInterrupted, SendError
from synthlog.models.fire import DryRunResult, FireResult, PlanDevice, PlanPacing
from synthlog.models.stream import parse_percent
from synthlog.output.sinks import Sink, open_sink
from synthlog.output.targets import resolve_target
from synthlog.pipeline.fire import FireAborted, FireStats, fire_device, run_fire, validate_event
from synthlog.pipeline.pacing import (
    CATCHUP,
    TICK,
    Clock,
    Interrupted,
    Pacer,
    SystemClock,
    planned_total,
)
from synthlog.pipeline.patterns import PATTERNS, Pattern, parse_duration, parse_rate
from synthlog.pipeline.plan import build_dry_run
from synthlog.pipeline.report import eps_report
from synthlog.profiles import loader
from synthlog.profiles.schema import Profile
from synthlog.services import environment as environment_service
from synthlog.services import identity as identity_service
from synthlog.workspace.layout import load_workspace_config
from synthlog.workspace.resolve import resolve


def _parse_start(value: str | None) -> datetime:
    if value is None:
        return datetime.now(UTC).replace(microsecond=0)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise InputError(
            f"invalid --start '{value}'; use ISO 8601, e.g. 2026-11-30T07:00:00Z"
        ) from None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _new_run_dir(runs: Path, now: datetime, kind: str = "fire") -> Path:
    base = f"{kind}-{now:%Y%m%dT%H%M%SZ}"
    runs.mkdir(parents=True, exist_ok=True)
    for n in range(1, 10_000):
        folder = runs / (base if n == 1 else f"{base}-{n}")
        try:
            folder.mkdir()
        except FileExistsError:
            continue
        return folder
    raise InputError(f"cannot create a run folder in {runs}")


def parse_edge_cases(value: str | None) -> float | None:
    """`--edge-cases 5%` to a percentage; None when not given."""
    if value is None:
        return None
    try:
        return parse_percent(value)
    except ValueError as exc:
        raise InputError(f"invalid --edge-cases: {exc}") from None


def load_approved(profile_id: str, workspace_dir: Path, allow_draft: bool) -> loader.LoadedProfile:
    """The profile, or InputError when it is not approved (or changed since) and no override."""
    item = loader.get(profile_id, load_config().library, workspace_dir / "profiles")
    profile = item.profile
    if profile.status != "approved" and not allow_draft:
        raise InputError(
            f"profile '{profile.id}' has status '{profile.status}'; only approved profiles "
            "can be fired (use --allow-draft to override)"
        )
    if item.approval == "modified" and not allow_draft:
        raise InputError(
            f"profile '{profile.id}' changed after it was approved ({item.path}); bump its "
            "revision, set 'status: draft', run 'profile validate --mark' and have it approved "
            "again (or use --allow-draft)"
        )
    return item


def check_representation(profile: Profile, representation: str | None) -> str:
    rep = representation or profile.format.name
    if rep not in profile.representation_names:
        raise InputError(
            f"unknown representation '{rep}'; available: {', '.join(profile.representation_names)}"
        )
    return rep


@dataclass(frozen=True)
class Timing:
    """A realtime run: events paced in wall-clock time, stamped with the time they are sent.

    `total` is how many events it will send: the count, or what rate x duration comes to,
    whichever is smaller (a run stops at the first limit it reaches).
    """

    rate_text: str
    pattern: Pattern
    duration: float | None
    count: int | None
    total: int

    def plan(self) -> PlanPacing:
        return PlanPacing(
            rate=self.pattern.base,
            pattern=self.pattern.name,
            duration_seconds=self.duration,
            events=self.total,
        )

    def pacer(self, clock: Clock) -> Pacer:
        return Pacer(self.pattern, self.total, self.duration, clock)


def plan_timing(
    *,
    count: int | None,
    rate: str | None,
    duration: str | None,
    pattern: str | None,
    start: str | None,
    now: datetime,
) -> Timing | None:
    """Combine the size options. None means a backfill run: back-to-back, `count` events.

    Without `--rate` only `--count` applies. With a rate, the run is realtime and needs
    `--count`, `--duration` or both; `--start` makes no sense (events are stamped with the
    time they are sent).
    """
    if rate is None:
        if duration is not None or pattern is not None:
            raise InputError("--duration and --pattern need --rate (they pace a realtime run)")
        if count is None:
            raise InputError("give --count (or --rate with --count or --duration)")
        return None
    if start is not None:
        raise InputError("--start does not apply with --rate: realtime events carry the send time")
    if count is None and duration is None:
        raise InputError("a realtime run needs --count or --duration (or both)")
    name = pattern or "steady"
    if name not in PATTERNS:
        raise InputError(f"unknown --pattern '{name}'; use {', '.join(PATTERNS)}")
    try:
        base = parse_rate(rate)
        seconds = parse_duration(duration) if duration is not None else None
    except ValueError as exc:
        raise InputError(str(exc)) from None
    tod = now.hour * 3600 + now.minute * 60 + now.second + now.microsecond / 1e6
    shape = Pattern(name=name, base=base, start_tod=tod)  # type: ignore[arg-type]
    total = planned_total(shape, count, seconds)
    if total < 1:
        raise InputError("the rate and duration come to less than one event")
    return Timing(str(rate), shape, seconds, count, total)


def timing_record(
    timing: Timing | None, pacer: Pacer | None, started: datetime, elapsed: float
) -> dict[str, Any]:
    """The `timing` and `eps` blocks of run.json (backfill runs only get timing.mode)."""
    if timing is None or pacer is None:
        return {"timing": {"mode": "backfill", "elapsed_seconds": round(elapsed, 3)}}
    p = timing.pattern
    params: dict[str, Any] = {}
    if p.name == "burst":
        params = {
            "burst_factor": p.burst_factor,
            "burst_period_seconds": p.burst_period,
            "burst_length_seconds": p.burst_length,
        }
    elif p.name == "diurnal":
        params = {"amplitude": p.amplitude, "peak_hour_utc": p.peak_hour}
    report = eps_report(pacer.recorder, p, started, timing.duration)
    return {
        "timing": {
            "mode": "realtime",
            "rate": timing.rate_text,
            "rate_eps": p.base,
            "pattern": p.name,
            **params,
            "duration_seconds": timing.duration,
            "count_limit": timing.count,
            "planned_events": timing.total,
            "tick_seconds": TICK,
            "catchup_factor": CATCHUP,
            "elapsed_seconds": round(pacer.recorder.elapsed, 3),
        },
        "eps": {"windows": report["windows"], "summary": report["summary"]},
        "lag": report["lag"],
    }


def pacing_summary(record: dict[str, Any]) -> dict[str, Any] | None:
    """The EPS summary and lag of a realtime run, for the command result."""
    if record["timing"]["mode"] != "realtime":
        return None
    return {**record["eps"]["summary"], "lag": record["lag"]}


def sink_record(sink: Sink, target_name: str | None) -> dict[str, Any]:
    record: dict[str, Any] = {"type": sink.type, "target": sink.target}
    if target_name:
        record["name"] = target_name
    if sink.type == "http":  # events the server accepted, and events lost to failed batches
        record["events_accepted"] = sink.sent  # type: ignore[attr-defined]
        record["events_failed"] = sink.failed  # type: ignore[attr-defined]
    elif sink.type == "wazuh-agent":
        record["agent"] = sink.agent  # type: ignore[attr-defined]
        record["events_sent"] = sink.sent  # type: ignore[attr-defined]
        record["confirmed"] = sink.confirmed  # type: ignore[attr-defined]
    return record


def closing_warnings(sink: Sink) -> list[str]:
    """Warnings a sink has once it is closed (only the wazuh-agent sink has any)."""
    method = getattr(sink, "closing_warnings", None)
    return method() if method is not None else []


def check_sink_representation(sink: Sink, representation: str | None) -> None:
    """The agent protocol carries the event's XML; the decoded JSON form is what comes after."""
    if sink.type == "wazuh-agent" and representation == "wazuh_eventchannel":
        raise InputError(
            "a wazuh-agent target needs the 'xml' representation: the manager builds the "
            "wazuh_eventchannel JSON itself"
        )


@dataclass
class _Prepared:
    """Everything a run needs, validated; no sink has been used and nothing is written."""

    workspace_dir: Path
    item: loader.LoadedProfile
    profile: Profile
    representation: str
    start: datetime
    sink: Sink
    target_name: str | None
    event: str | None
    edge_rate: float
    count: int  # events to render: the count, or what the realtime pacing comes to
    timing: Timing | None  # set for a realtime run
    identity: str = "default"
    source_ips: dict[str, str] | None = None  # from --env


def _prepare(
    profile_id: str,
    *,
    count: int | None,
    rate: str | None = None,
    duration: str | None = None,
    pattern: str | None = None,
    now: datetime,
    start: str | None,
    interval: float,
    representation: str | None,
    out: str,
    allow_draft: bool,
    workspace: str | None,
    event: str | None = None,
    edge_cases: str | None = None,
    identity: str | None = None,
    env: str | None = None,
) -> _Prepared:
    if count is not None and count < 1:
        raise InputError("--count must be at least 1")
    if interval < 0:
        raise InputError("--interval must not be negative")
    timing = plan_timing(
        count=count, rate=rate, duration=duration, pattern=pattern, start=start, now=now
    )
    start_time = _parse_start(start)
    ref = resolve(workspace)
    workspace_dir = Path(ref.path)
    item = load_approved(profile_id, workspace_dir, allow_draft)
    profile = item.profile
    rep = check_representation(profile, representation)
    validate_event(profile, event)
    edge_percent = parse_edge_cases(edge_cases)
    targets = load_workspace_config(workspace_dir).targets if out.startswith("@") else {}
    uri, target_name = resolve_target(out, targets)
    sink = open_sink(uri, workspace_dir)  # validates --out before anything is written
    check_sink_representation(sink, rep)
    mode = identity_service.parse_identity(identity)
    source_ips = environment_service.source_ips_from(env, workspace_dir)
    return _Prepared(
        workspace_dir,
        item,
        profile,
        rep,
        start_time,
        sink,
        target_name,
        event,
        (edge_percent or 0.0) / 100,
        timing.total if timing else count or 0,
        timing,
        mode,
        source_ips,
    )


def _sink_label(sink: Sink) -> str:
    if sink.type == "stdout":
        return "-"
    return f"file:{sink.target}" if sink.type == "file" else sink.target


def dry_run(
    profile_id: str,
    *,
    count: int | None = None,
    rate: str | None = None,
    duration: str | None = None,
    pattern: str | None = None,
    seed: int = 1,
    start: str | None = None,
    interval: float = 1.0,
    representation: str | None = None,
    out: str = "-",
    allow_draft: bool = False,
    samples: int = 3,
    workspace: str | None = None,
    event: str | None = None,
    edge_cases: str | None = None,
    identity: str | None = None,
    env: str | None = None,
) -> DryRunResult:
    """Validate like `fire` and show the plan and sample lines. Opens no sink, writes nothing."""
    if samples < 0:
        raise InputError("--samples must not be negative")
    prep = _prepare(
        profile_id,
        count=count,
        rate=rate,
        duration=duration,
        pattern=pattern,
        now=SystemClock().now(),
        start=start,
        interval=interval,
        representation=representation,
        out=out,
        allow_draft=allow_draft,
        workspace=workspace,
        event=event,
        edge_cases=edge_cases,
        identity=identity,
        env=env,
    )
    result = build_dry_run(
        prep.profile,
        target=_sink_label(prep.sink),
        target_name=prep.target_name,
        seed=seed,
        start=prep.start,
        interval=interval,
        count=prep.count,
        representation=prep.representation,
        samples=samples,
        event=prep.event,
        edge_rate=prep.edge_rate,
        pacing=prep.timing.plan() if prep.timing else None,
        source_ips=prep.source_ips,
    )
    result.plan.identity = identity_service.plan_identity(
        prep.identity, prep.sink, result.plan.devices, check=True
    )
    return result


def fire(
    profile_id: str,
    *,
    count: int | None = None,
    rate: str | None = None,
    duration: str | None = None,
    pattern: str | None = None,
    seed: int = 1,
    start: str | None = None,
    interval: float = 1.0,
    representation: str | None = None,
    out: str = "-",
    allow_draft: bool = False,
    workspace: str | None = None,
    event: str | None = None,
    edge_cases: str | None = None,
    identity: str | None = None,
    env: str | None = None,
    clock: Clock | None = None,
) -> FireResult:
    """Fire one profile; with `rate` the events are paced in wall-clock time."""
    clock = clock or SystemClock()
    prep = _prepare(
        profile_id,
        count=count,
        rate=rate,
        duration=duration,
        pattern=pattern,
        now=clock.now(),
        start=start,
        interval=interval,
        representation=representation,
        out=out,
        allow_draft=allow_draft,
        workspace=workspace,
        event=event,
        edge_cases=edge_cases,
        identity=identity,
        env=env,
    )
    sink, profile, rep, start_time = prep.sink, prep.profile, prep.representation, prep.start
    planned = fire_device(profile, seed, prep.source_ips)
    shown = PlanDevice(id=planned.id, hostname=planned.hostname, source_ip=planned.source_ip)
    id_plan = identity_service.plan_identity(prep.identity, sink, [shown], check=True)
    try:
        warnings = identity_service.apply_identity(id_plan, sink, [shown])
    except InputError:
        sink.close()
        raise
    started = clock.now()
    run_dir = _new_run_dir(prep.workspace_dir / "runs", started)
    failure: SendError | None = None
    interrupted = False
    stats: FireStats | None = None
    pacer = prep.timing.pacer(clock) if prep.timing else None
    began = clock.monotonic()
    try:
        stats = run_fire(
            profile,
            sink,
            seed=seed,
            start=start_time,
            interval=interval,
            count=prep.count,
            representation=rep,
            event=prep.event,
            edge_rate=prep.edge_rate,
            pacer=pacer,
            source_ips=prep.source_ips,
        )
    except FireAborted as aborted:
        stats, failure = aborted.stats, aborted.cause
    except Interrupted as stopped:
        stats, interrupted = stopped.stats, True  # type: ignore[assignment]
    finally:
        sink.close()
    assert stats is not None
    warnings += closing_warnings(sink)
    finished = clock.now()
    device = stats.device
    record: dict[str, Any] = {
        "run_id": run_dir.name,
        "kind": "fire",
        "synthlog_version": __version__,
        "started_at": _iso(started),
        "finished_at": _iso(finished),
        "seed": seed,
        "start": _iso(start_time),
        "interval": interval,
        "count": prep.count,
        "interrupted": interrupted,
        **timing_record(prep.timing, pacer, started, clock.monotonic() - began),
        "profile": {
            "id": profile.id,
            "revision": profile.revision,
            "sha256": prep.item.sha256,
            "source": prep.item.source,
            "representation": rep,
        },
        "sink": sink_record(sink, prep.target_name),
        "identity": identity_service.identity_record(id_plan),
        "devices": [{"id": device.id, "hostname": device.hostname, "source_ip": device.source_ip}],
        "counts": {
            "total": stats.total,
            "by_device": stats.by_device,
            "by_event_type": stats.by_event_type,
        },
        "errors": [{"type": type(failure).__name__, "message": failure.message}] if failure else [],
    }
    if prep.event is not None:
        record["event"] = prep.event
    if prep.edge_rate > 0:
        record["edge_cases"] = {
            "percent": round(prep.edge_rate * 100, 6),
            "events": stats.edge_case_events,
        }
    synthetic = stats.synthetic.record()
    if synthetic:
        record["synthetic"] = synthetic
    (run_dir / "run.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    result = FireResult(
        run_id=run_dir.name,
        run_dir=str(run_dir),
        events=stats.total,
        by_event_type=stats.by_event_type,
        sink=_sink_label(sink),
        target_name=prep.target_name,
        outputs=sink.outputs,
        edge_case_events=stats.edge_case_events if prep.edge_rate > 0 else None,
        interrupted=interrupted,
        pacing=pacing_summary(record),
        identity=prep.identity,
        synthetic=synthetic,
        warnings=warnings,
    )
    if interrupted:
        raise RunInterrupted(
            f"interrupted after {stats.total} event(s); run.json written to {run_dir}",
            data=result.model_dump(mode="json"),
        )
    if failure is not None:
        failure.data = result.model_dump(mode="json")
        raise failure
    return result
