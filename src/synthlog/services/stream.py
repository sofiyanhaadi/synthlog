"""Stream service: `fire --stream`, a weighted mix of profiles sent to one sink."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from synthlog import __version__
from synthlog.config import error_path, load_yaml_mapping
from synthlog.env.lab_default import Device
from synthlog.errors import InputError, RunInterrupted, SendError, ValidationFailed
from synthlog.models.fire import (
    PlanDevice,
    PlanProfile,
    PlanSource,
    StreamDryRunResult,
    StreamFireResult,
    StreamPlan,
)
from synthlog.models.identity import IdentityPlan
from synthlog.models.stream import Stream
from synthlog.output.sinks import Sink, open_sink
from synthlog.output.targets import resolve_target
from synthlog.pipeline.fire import validate_event
from synthlog.pipeline.pacing import Clock, Interrupted, SystemClock
from synthlog.pipeline.stream import (
    SourcePlan,
    StreamAborted,
    StreamStats,
    render_stream,
    run_stream,
    stream_devices,
)
from synthlog.profiles import loader
from synthlog.services import environment as environment_service
from synthlog.services import identity as identity_service
from synthlog.services.fire import (
    Timing,
    _iso,
    _new_run_dir,
    _parse_start,
    _sink_label,
    check_representation,
    check_sink_representation,
    closing_warnings,
    load_approved,
    pacing_summary,
    parse_edge_cases,
    plan_timing,
    sink_record,
    timing_record,
)
from synthlog.workspace import isolation
from synthlog.workspace.layout import load_workspace_config
from synthlog.workspace.resolve import resolve

STREAMS_DIR = "streams"
_EXTENSIONS = (".yaml", ".yml")


def _available(workspace_dir: Path) -> list[str]:
    folder = workspace_dir / STREAMS_DIR
    if not folder.is_dir():
        return []
    return sorted(p.stem for p in folder.iterdir() if p.suffix in _EXTENSIONS)


def find_stream(ref: str, workspace_dir: Path) -> Path:
    """A stream file: a path (relative to the workspace, then to the cwd) or a name in streams/."""
    if "/" in ref or "\\" in ref or ref.endswith(_EXTENSIONS):
        path = Path(ref).expanduser()
        for candidate in (
            [path] if path.is_absolute() else [workspace_dir / path, Path.cwd() / path]
        ):
            if candidate.is_file():
                return candidate
        raise InputError(f"stream file not found: {ref}")
    for ext in _EXTENSIONS:
        candidate = workspace_dir / STREAMS_DIR / f"{ref}{ext}"
        if candidate.is_file():
            return candidate
    names = ", ".join(_available(workspace_dir)) or "none"
    raise InputError(f"unknown stream '{ref}'; streams in this workspace: {names}")


def load_stream(path: Path) -> Stream:
    data = load_yaml_mapping(path)
    try:
        return Stream.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        raise ValidationFailed(
            f"{path.name}: {first['msg'].removeprefix('Value error, ')}", path=error_path(exc)
        ) from exc


def _parse_events(values: list[str], stream: Stream) -> dict[str, str]:
    """`--event <profile>:<event type>` (repeatable) to {profile id: event type}."""
    locks: dict[str, str] = {}
    ids = {s.profile for s in stream.sources}
    for value in values:
        profile_id, sep, name = value.partition(":")
        if not sep or not profile_id or not name:
            raise InputError(
                f"--event '{value}': for a stream use <profile id>:<event type>, "
                f"with a profile id from the stream ({', '.join(sorted(ids))})"
            )
        if profile_id not in ids:
            raise InputError(
                f"--event '{value}': '{profile_id}' is not a source of stream '{stream.id}'; "
                f"sources: {', '.join(sorted(ids))}"
            )
        if locks.get(profile_id, name) != name:
            raise InputError(f"--event names two event types for '{profile_id}'")
        locks[profile_id] = name
    return locks


@dataclass
class _Prepared:
    workspace_dir: Path
    stream: Stream
    path: Path
    sha256: str
    sources: list[SourcePlan]
    loaded: list[loader.LoadedProfile]
    seed: int
    edge_percent: float | None
    start: datetime
    interval: float
    count: int  # events to render: the count, or what the realtime pacing comes to
    timing: Timing | None
    sink: Sink
    target_name: str | None
    identity: str = "default"
    source_ips: dict[str, str] | None = None  # from --env

    def devices(self) -> dict[str, Device]:
        """The devices of the run, with their addresses (stream file > --env > lab default)."""
        return stream_devices(self.sources, self.seed, self.source_ips)


def _prepare(
    stream_ref: str,
    *,
    count: int | None,
    rate: str | None,
    duration: str | None,
    pattern: str | None,
    now: datetime,
    seed: int | None,
    start: str | None,
    interval: float,
    representation: str | None,
    out: str,
    allow_draft: bool,
    workspace: str | None,
    events: list[str],
    edge_cases: str | None,
    identity: str | None = None,
    env: str | None = None,
) -> _Prepared:
    if count is not None and count < 1:
        raise InputError("--count must be at least 1")
    if interval < 0:
        raise InputError("--interval must not be negative")
    if representation is not None:
        raise InputError("--representation does not apply to a stream; set it per source")
    start_time = _parse_start(start)
    workspace_dir = Path(resolve(workspace).path)
    path = find_stream(stream_ref, workspace_dir)
    stream = load_stream(path)
    if stream.environment is not None:  # a reference in a workspace file: stay inside it
        isolation.check_reference(
            stream.environment, workspace_dir, field="environment", subdir="environments"
        )
    if stream.environment not in (None, "lab-default"):
        raise InputError(
            f"stream '{stream.id}': environment '{stream.environment}' is not available; "
            "only the built-in 'lab-default' is"
        )
    timing = plan_timing(
        count=count,
        rate=rate or stream.rate,
        duration=duration or stream.duration,
        pattern=pattern or stream.pattern,
        start=start,
        now=now,
    )
    locks = _parse_events(events, stream)
    sources: list[SourcePlan] = []
    loaded: list[loader.LoadedProfile] = []
    cache: dict[str, loader.LoadedProfile] = {}
    for source in stream.sources:
        if source.profile not in cache:
            cache[source.profile] = load_approved(source.profile, workspace_dir, allow_draft)
        item = cache[source.profile]
        event = locks.get(source.profile, source.event)
        validate_event(item.profile, event)
        loaded.append(item)
        sources.append(
            SourcePlan(
                label=source.profile + (f"@{source.device}" if source.device else ""),
                profile=item.profile,
                representation=check_representation(item.profile, source.representation),
                weight=source.weight,
                device_name=source.device,
                event=event,
                source_ip=source.source_ip,
            )
        )
    cli_edge = parse_edge_cases(edge_cases)
    edge_percent = cli_edge if cli_edge is not None else stream.edge_cases
    targets = load_workspace_config(workspace_dir).targets if out.startswith("@") else {}
    uri, target_name = resolve_target(out, targets)
    sink = open_sink(uri, workspace_dir)
    for planned_source in sources:
        check_sink_representation(sink, planned_source.representation)
    mode = identity_service.parse_identity(identity)
    source_ips = environment_service.source_ips_from(env, workspace_dir)
    chosen_seed = seed if seed is not None else (stream.seed if stream.seed is not None else 1)
    return _Prepared(
        workspace_dir=workspace_dir,
        stream=stream,
        path=path,
        sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        sources=sources,
        loaded=loaded,
        seed=chosen_seed,
        edge_percent=edge_percent,
        start=start_time,
        interval=interval,
        count=timing.total if timing else count or 0,
        timing=timing,
        sink=sink,
        target_name=target_name,
        identity=mode,
        source_ips=source_ips,
    )


def _edge_rate(prep: _Prepared) -> float:
    return (prep.edge_percent or 0.0) / 100


def dry_run_stream(
    stream_ref: str,
    *,
    count: int | None = None,
    rate: str | None = None,
    duration: str | None = None,
    pattern: str | None = None,
    seed: int | None = None,
    start: str | None = None,
    interval: float = 1.0,
    representation: str | None = None,
    out: str = "-",
    allow_draft: bool = False,
    samples: int = 3,
    workspace: str | None = None,
    events: list[str] | None = None,
    edge_cases: str | None = None,
    identity: str | None = None,
    env: str | None = None,
) -> StreamDryRunResult:
    """Validate like `fire --stream` and show the plan and sample lines; sends nothing."""
    clock = SystemClock()
    if samples < 0:
        raise InputError("--samples must not be negative")
    prep = _prepare(
        stream_ref,
        count=count,
        rate=rate,
        duration=duration,
        pattern=pattern,
        now=clock.now(),
        seed=seed,
        start=start,
        interval=interval,
        representation=representation,
        out=out,
        allow_draft=allow_draft,
        workspace=workspace,
        events=events or [],
        edge_cases=edge_cases,
        identity=identity,
        env=env,
    )
    devices, rendered = render_stream(
        prep.sources,
        seed=prep.seed,
        start=prep.start,
        interval=interval,
        count=min(samples, prep.count),
        edge_rate=_edge_rate(prep),
        source_ips=prep.source_ips,
    )
    lines = [event.line for _, _, event in rendered]
    total = sum(s.weight for s in prep.sources)
    plan = StreamPlan(
        target=_sink_label(prep.sink),
        target_name=prep.target_name,
        stream=prep.stream.id,
        sources=[
            PlanSource(
                label=plan.label,
                profile=PlanProfile(
                    id=plan.profile.id,
                    revision=plan.profile.revision,
                    status=plan.profile.status,
                    vendor=plan.profile.vendor,
                    product=plan.profile.product,
                    log_type=plan.profile.log_type,
                ),
                representation=plan.representation,
                weight=plan.weight,
                share=plan.weight / total,
                device=plan.device_name,
                event=plan.event,
            )
            for plan in prep.sources
        ],
        devices=[
            PlanDevice(id=d.id, hostname=d.hostname, source_ip=d.source_ip)
            for d in devices.values()
        ],
        count=prep.count,
        seed=prep.seed,
        start=_iso(prep.start),
        interval=interval,
        edge_cases=prep.edge_percent,
        pacing=prep.timing.plan() if prep.timing else None,
        identity=identity_service.plan_identity(
            prep.identity, prep.sink, devices.values(), check=True
        ),
    )
    return StreamDryRunResult(plan=plan, samples=lines)


def _record(
    prep: _Prepared,
    run_id: str,
    started: datetime,
    finished: datetime,
    stats: StreamStats,
    failure: SendError | None,
    interrupted: bool,
    timing: dict[str, Any],
    id_plan: IdentityPlan,
) -> dict[str, Any]:
    total = sum(s.weight for s in prep.sources)
    sources = []
    for plan, item in zip(prep.sources, prep.loaded, strict=True):
        counted = stats.by_source.get(plan.label)
        sources.append(
            {
                "label": plan.label,
                "profile": {
                    "id": plan.profile.id,
                    "revision": plan.profile.revision,
                    "sha256": item.sha256,
                    "source": item.source,
                    "representation": plan.representation,
                },
                "device": plan.device_name,
                "weight": plan.weight,
                "share": round(plan.weight / total, 6),
                "event": plan.event,
                "events": counted.events if counted else 0,
                "by_event_type": counted.by_event_type if counted else {},
                "edge_case_events": counted.edge_case_events if counted else 0,
            }
        )
    record: dict[str, Any] = {
        "run_id": run_id,
        "kind": "fire",
        "synthlog_version": __version__,
        "started_at": _iso(started),
        "finished_at": _iso(finished),
        "seed": prep.seed,
        "start": _iso(prep.start),
        "interval": prep.interval,
        "count": prep.count,
        "interrupted": interrupted,
        **timing,
        "stream": {"id": prep.stream.id, "path": str(prep.path), "sha256": prep.sha256},
        "sources": sources,
        "sink": sink_record(prep.sink, prep.target_name),
        "identity": identity_service.identity_record(id_plan),
        "devices": [
            {"id": d.id, "hostname": d.hostname, "source_ip": d.source_ip}
            for d in stats.devices.values()
        ],
        "counts": {
            "total": stats.total,
            "by_source": {label: s.events for label, s in stats.by_source.items()},
            "by_device": stats.by_device,
            "by_event_type": stats.by_event_type,
        },
        "errors": [{"type": type(failure).__name__, "message": failure.message}] if failure else [],
    }
    if prep.edge_percent:
        record["edge_cases"] = {"percent": prep.edge_percent, "events": stats.edge_case_events}
    synthetic = stats.synthetic.record()
    if synthetic:
        record["synthetic"] = synthetic
    return record


def fire_stream(
    stream_ref: str,
    *,
    count: int | None = None,
    rate: str | None = None,
    duration: str | None = None,
    pattern: str | None = None,
    seed: int | None = None,
    start: str | None = None,
    interval: float = 1.0,
    representation: str | None = None,
    out: str = "-",
    allow_draft: bool = False,
    workspace: str | None = None,
    events: list[str] | None = None,
    edge_cases: str | None = None,
    identity: str | None = None,
    env: str | None = None,
    clock: Clock | None = None,
) -> StreamFireResult:
    """Fire a stream; with a rate (CLI or stream file) events are paced in wall-clock time."""
    clock = clock or SystemClock()
    prep = _prepare(
        stream_ref,
        count=count,
        rate=rate,
        duration=duration,
        pattern=pattern,
        now=clock.now(),
        seed=seed,
        start=start,
        interval=interval,
        representation=representation,
        out=out,
        allow_draft=allow_draft,
        workspace=workspace,
        events=events or [],
        edge_cases=edge_cases,
        identity=identity,
        env=env,
    )
    planned = prep.devices()
    id_plan = identity_service.plan_identity(prep.identity, prep.sink, planned.values(), check=True)
    try:
        warnings = identity_service.apply_identity(id_plan, prep.sink, planned.values())
    except InputError:
        prep.sink.close()
        raise
    started = clock.now()
    run_dir = _new_run_dir(prep.workspace_dir / "runs", started)
    failure: SendError | None = None
    interrupted = False
    stats: StreamStats | None = None
    pacer = prep.timing.pacer(clock) if prep.timing else None
    began = clock.monotonic()
    try:
        stats = run_stream(
            prep.sources,
            prep.sink,
            seed=prep.seed,
            start=prep.start,
            interval=interval,
            count=prep.count,
            edge_rate=_edge_rate(prep),
            pacer=pacer,
            source_ips=prep.source_ips,
        )
    except StreamAborted as aborted:
        stats, failure = aborted.stats, aborted.cause
    except Interrupted as stopped:
        stats, interrupted = stopped.stats, True  # type: ignore[assignment]
    finally:
        prep.sink.close()
    assert stats is not None
    warnings += closing_warnings(prep.sink)
    record = _record(
        prep,
        run_dir.name,
        started,
        clock.now(),
        stats,
        failure,
        interrupted,
        timing_record(prep.timing, pacer, started, clock.monotonic() - began),
        id_plan,
    )
    (run_dir / "run.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    result = StreamFireResult(
        run_id=run_dir.name,
        run_dir=str(run_dir),
        events=stats.total,
        by_event_type=stats.by_event_type,
        sink=_sink_label(prep.sink),
        target_name=prep.target_name,
        outputs=prep.sink.outputs,
        edge_case_events=stats.edge_case_events if prep.edge_percent else None,
        stream=prep.stream.id,
        by_source={
            plan.label: stats.by_source[plan.label].events if plan.label in stats.by_source else 0
            for plan in prep.sources
        },
        interrupted=interrupted,
        pacing=pacing_summary(record),
        identity=prep.identity,
        synthetic=record.get("synthetic"),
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


__all__ = ["dry_run_stream", "find_stream", "fire_stream", "load_stream"]
