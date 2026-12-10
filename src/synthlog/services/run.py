"""Run service: `synthlog run SCENARIO --mode backfill|realtime` (SPEC 4.4.6, Tasks 23 and 26).

Routes every activity of the scenario, builds the timeline (steps, red herrings, background)
and writes the run bundle. `backfill` renders the whole timeline at once with the scenario's own
times. `realtime` plays the same timeline in wall-clock time (`scenario.realtime` maps the
times, `SchedulePacer` paces the sends) and records each line's lateness against its schedule.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from synthlog import __version__
from synthlog.errors import InputError, RunInterrupted, SendError
from synthlog.models.run import RunDryRun, RunResult
from synthlog.models.scenario import ScenarioIssue
from synthlog.output.sinks import FileSink, Sink, open_sink
from synthlog.output.targets import resolve_target
from synthlog.pipeline.pacing import Clock, LatenessRecorder, SchedulePacer, SystemClock
from synthlog.scenario import bundle, ground_truth
from synthlog.scenario.backfill import Backfill, BackfillStats, Routes
from synthlog.scenario.background import build_background, offset_minutes
from synthlog.scenario.context import ScenarioContext
from synthlog.scenario.detect import DETECT_PRODUCTS, detect_alerts
from synthlog.scenario.realtime import DEFAULT_SPEED, Schedule, parse_speed, wall_seconds_text
from synthlog.scenario.router import RouteError
from synthlog.scenario.timeline import TimelineItem, build_timeline, merge_background
from synthlog.services import scenario as scenario_service
from synthlog.workspace.layout import load_workspace_config
from synthlog.workspace.resolve import resolve

MODES = ("backfill", "realtime")


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _route_all(prepared: scenario_service.Prepared) -> tuple[Routes, list[str]]:
    """Route every activity once; warnings as `scenario check` gives them."""
    scenario, router = prepared.scenario, prepared.router
    routes: Routes = {}
    issues: list[ScenarioIssue] = []
    warnings: list[str] = []
    pools = scenario_service.PoolWarnings(prepared.usable)
    for key in ("steps", "red_herrings"):
        for i, moment in enumerate(getattr(scenario, key)):
            for j, act in enumerate(moment.activities):
                where = f"{key}.{i}.activities.{j}"
                try:
                    result = router.route(act, where)
                    detected = detect_alerts(router, act, prepared.usable, where)
                except RouteError as exc:
                    issues.append(ScenarioIssue(path=exc.path, message=str(exc)))
                    continue
                result.alerts = detected.alerts
                result.warnings += detected.warnings
                routes[(moment.id, j)] = result
                warnings += result.warnings
                for obs in result.alerts:
                    for name, model in (act.detect or {}).items():
                        if DETECT_PRODUCTS[name].profile_id == obs.profile_id:
                            pools.check_detect(name, model, obs, where)
                if act.type in ("net.connection", "net.exploit"):
                    warnings += scenario_service.country_warnings(router, act, where)  # type: ignore[arg-type]
                if act.type == "net.exploit":
                    for obs in result.observations:
                        pools.check(act, obs, where)  # type: ignore[arg-type]
    scenario_service.raise_on(prepared.path.name, issues)
    return routes, [*warnings, *pools.warnings]


def _open_sink(
    out: str | None, workspace_dir: Path, bundle_dir: Path | None
) -> tuple[Sink, str | None]:
    """The sink for `--out`; the bundle's `logs/` folder for the default and for `file:`."""
    if out is None or out == "file:":
        return FileSink((bundle_dir or workspace_dir) / "logs"), None
    targets = load_workspace_config(workspace_dir).targets if out.startswith("@") else {}
    uri, name = resolve_target(out, targets)
    if uri == "file:":
        return FileSink((bundle_dir or workspace_dir) / "logs"), name
    return open_sink(uri, workspace_dir), name


@dataclass
class _Built:
    """A scenario resolved, routed and turned into a timeline; nothing written yet."""

    workspace_dir: Path
    prepared: scenario_service.Prepared
    scenario: Any
    seed: int
    routes: Routes
    route_warnings: list[str]
    ctx: ScenarioContext
    plan: Any
    items: list[TimelineItem]
    realtime: bool
    speed: float


def _build(
    ref: str,
    *,
    mode: str,
    speed: str | None,
    out: str | None,
    env: str | None,
    seed: int | None,
    allow_draft: bool,
    workspace: str | None,
) -> _Built:
    if mode not in MODES:
        raise InputError(f"unknown --mode '{mode}'; use backfill or realtime")
    if speed is not None and mode != "realtime":
        raise InputError("--speed only applies to --mode realtime")
    realtime = mode == "realtime"
    speed_value = parse_speed(speed) if realtime and speed is not None else DEFAULT_SPEED
    workspace_dir = Path(resolve(workspace).path)
    prepared = scenario_service.prepare(
        ref, env=env, workspace_dir=workspace_dir, allow_draft=allow_draft
    )
    scenario = prepared.scenario
    effective_seed = scenario.seed if seed is None else seed
    routes, route_warnings = _route_all(prepared)
    _check_sink_spec(out, workspace_dir)
    ctx = ScenarioContext(prepared.environment, effective_seed, scenario.start)
    plan = build_background(
        scenario,
        prepared.environment,
        prepared.router,
        effective_seed,
        offset_minutes(ctx.tz_offset),
    )
    routes.update(plan.routes)
    items = merge_background(build_timeline(scenario, effective_seed), plan.items)
    return _Built(
        workspace_dir,
        prepared,
        scenario,
        effective_seed,
        routes,
        route_warnings,
        ctx,
        plan,
        items,
        realtime,
        speed_value,
    )


def run(
    ref: str,
    *,
    mode: str = "backfill",
    speed: str | None = None,
    out: str | None = None,
    env: str | None = None,
    seed: int | None = None,
    allow_draft: bool = False,
    workspace: str | None = None,
    clock: Clock | None = None,
) -> RunResult:
    """Run a scenario: backfill renders the whole timeline now, realtime plays it in wall time.

    `clock` is for tests; realtime uses the system clock by default.
    """
    built = _build(
        ref,
        mode=mode,
        speed=speed,
        out=out,
        env=env,
        seed=seed,
        allow_draft=allow_draft,
        workspace=workspace,
    )
    workspace_dir, prepared, scenario = built.workspace_dir, built.prepared, built.scenario
    effective_seed, route_warnings, plan, items = (
        built.seed,
        built.route_warnings,
        built.plan,
        built.items,
    )
    routes, ctx, realtime, speed_value = built.routes, built.ctx, built.realtime, built.speed

    clock = clock or SystemClock()
    run_at = datetime.now(UTC)
    schedule: Schedule | None = None
    if realtime:
        # t0 is chosen last, so the set-up above does not make the first events late
        schedule = Schedule.starting(clock.now(), scenario.start, speed_value)
        ctx = ScenarioContext(prepared.environment, effective_seed, schedule.t0)
    run_dir = bundle.new_bundle_dir(workspace_dir / "runs", scenario, schedule)
    sink, target_name = _open_sink(out, workspace_dir, run_dir)
    manifest = bundle.ManifestWriter(run_dir / "manifest.jsonl")
    bundle.write_resolved(
        run_dir / "scenario.resolved.yaml", scenario, prepared.environment, effective_seed
    )
    pacer = SchedulePacer(clock)
    scheduled_now = [scenario.start]  # the scheduled time of the item being rendered

    def write_manifest(entry: dict[str, Any]) -> None:
        if schedule is not None:
            entry["lateness_ms"] = pacer.stamp(scheduled_now[0])
        manifest.write(entry)

    backfill = Backfill(
        scenario_id=scenario.id,
        seed=effective_seed,
        context=ctx,
        profiles=prepared.usable,
        routes=routes,
        sink=sink,
        manifest=write_manifest,
    )

    def play(item: TimelineItem) -> None:
        assert schedule is not None
        scheduled_now[0] = schedule.wall(item.time)
        backfill.render(replace(item, time=scheduled_now[0]))

    failure: SendError | None = None
    interrupted = False
    interrupted_at: datetime | None = None
    try:
        if schedule is None:
            backfill.run(items)
        else:
            sched = schedule
            pacer.run(items, lambda item: sched.wall(item.time), play, sink.flush)
    except SendError as exc:
        failure = exc
    except KeyboardInterrupt:
        interrupted = True
        if schedule is not None:
            interrupted_at = schedule.scenario(clock.now())
    finally:
        manifest.close()
        sink.close()
    stats = backfill.stats

    warnings = [*prepared.warnings, *ctx.warnings, *route_warnings, *plan.warnings]
    ground_truth.write(
        run_dir / "GROUND_TRUTH.md",
        scenario=scenario,
        environment=prepared.environment,
        seed=effective_seed,
        stats=stats,
        background=plan.summary,
        profiles=prepared.usable,
        warnings=warnings,
        interrupted=interrupted,
        schedule=schedule,
        interrupted_at=interrupted_at,
    )
    in_bundle = isinstance(sink, FileSink) and sink.folder == run_dir / "logs"
    synthetic = stats.synthetic.record()
    record = _record(
        run_dir=run_dir,
        run_at=run_at,
        prepared=prepared,
        seed=effective_seed,
        stats=stats,
        sink=sink,
        sink_target="logs" if in_bundle else sink.target,
        target_name=target_name,
        warnings=warnings,
        background=plan.summary,
        interrupted=interrupted,
        failure=failure,
        synthetic=synthetic,
        schedule=schedule,
        lateness=pacer.recorder if schedule is not None else None,
    )
    bundle.write_run_json(run_dir / "run.json", record)
    result = RunResult(
        run_id=run_dir.name,
        run_dir=str(run_dir),
        mode=mode,
        scenario=scenario.id,
        seed=effective_seed,
        events=stats.total,
        by_device=stats.by_device,
        by_step=stats.by_step,
        sink=("file:logs" if in_bundle else _sink_label(sink)),
        target_name=target_name,
        outputs=[o for o in sink.outputs if o != "-"],
        background_events=stats.by_label.get("background", 0),
        background_skipped=plan.skipped,
        interrupted=interrupted,
        status=record["status"],
        speed=schedule.speed if schedule is not None else None,
        t0=_iso(schedule.t0) if schedule is not None else None,
        realtime=record.get("realtime"),
        synthetic=synthetic,
        warnings=warnings,
    )
    if interrupted:
        raise RunInterrupted(
            f"interrupted after {stats.total} line(s); run.json written to {run_dir}",
            data=result.model_dump(mode="json"),
        )
    if failure is not None:
        failure.data = result.model_dump(mode="json")
        raise failure
    return result


class _SamplingSink:
    """A sink that sends and writes nothing: it counts, and keeps the first lines per device."""

    type = "dry-run"
    target = "dry-run"

    def __init__(self, samples: int) -> None:
        self.limit = samples
        self.outputs: list[str] = []
        self.lines: dict[str, list[str]] = {}

    def write(self, device_id: str, line: str, profile_id: str = "") -> None:
        kept = self.lines.get(device_id, [])
        if len(kept) < self.limit:
            self.lines.setdefault(device_id, kept).append(line)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


def dry_run(
    ref: str,
    *,
    mode: str = "backfill",
    speed: str | None = None,
    out: str | None = None,
    env: str | None = None,
    seed: int | None = None,
    allow_draft: bool = False,
    samples: int = 3,
    workspace: str | None = None,
    clock: Clock | None = None,
) -> RunDryRun:
    """Render the scenario as `run` would, but write nothing and send nothing.

    No runs/ folder is made and the `--out` sink is only validated. Memory stays bounded: every
    line is counted, only the first `samples` per device are kept.
    """
    if samples < 0:
        raise InputError("--samples must be 0 or more")
    built = _build(
        ref,
        mode=mode,
        speed=speed,
        out=out,
        env=env,
        seed=seed,
        allow_draft=allow_draft,
        workspace=workspace,
    )
    scenario, prepared, ctx, items = built.scenario, built.prepared, built.ctx, built.items
    schedule: Schedule | None = None
    if built.realtime:
        clock = clock or SystemClock()
        schedule = Schedule.starting(clock.now(), scenario.start, built.speed)
        ctx = ScenarioContext(prepared.environment, built.seed, schedule.t0)
    sink = _SamplingSink(samples)
    backfill = Backfill(
        scenario_id=scenario.id,
        seed=built.seed,
        context=ctx,
        profiles=prepared.usable,
        routes=built.routes,
        sink=sink,
        manifest=lambda entry: None,
    )
    wall_seconds: float | None = None
    for item in items:
        if schedule is not None:
            item = replace(item, time=schedule.wall(item.time))
        backfill.render(item)
    if schedule is not None and items:
        last = max(item.time for item in items)
        wall_seconds = max(0.0, schedule.wall_duration((last - scenario.start).total_seconds()))
    stats = backfill.stats
    spec_sink, target_name = _open_sink(out, built.workspace_dir, None)
    spec_sink.close()
    in_bundle = isinstance(spec_sink, FileSink) and spec_sink.folder == built.workspace_dir / "logs"
    target = "file:logs" if in_bundle else _sink_label(spec_sink)
    return RunDryRun(
        scenario=scenario.id,
        environment=prepared.environment.id,
        mode=mode,
        seed=built.seed,
        speed=schedule.speed if schedule is not None else None,
        t0=_iso(schedule.t0) if schedule is not None else None,
        wall_duration_seconds=wall_seconds,
        wall_duration=wall_seconds_text(wall_seconds) if wall_seconds is not None else None,
        target=target,
        target_name=target_name,
        events=stats.total,
        by_device=dict(sorted(stats.by_device.items())),
        by_label=dict(sorted(stats.by_label.items())),
        warnings=[*prepared.warnings, *ctx.warnings, *built.route_warnings, *built.plan.warnings],
        samples=dict(sorted(sink.lines.items())),
    )


def _check_sink_spec(out: str | None, workspace_dir: Path) -> None:
    """Validate `--out` before anything is written (a sink opens nothing until first write)."""
    sink, _name = _open_sink(out, workspace_dir, None)
    sink.close()


def _sink_label(sink: Sink) -> str:
    if sink.type == "stdout":
        return "-"
    return f"file:{sink.target}" if sink.type == "file" else sink.target


def _record(
    *,
    run_dir: Path,
    run_at: datetime,
    prepared: scenario_service.Prepared,
    seed: int,
    stats: BackfillStats,
    sink: Sink,
    sink_target: str,
    target_name: str | None,
    warnings: list[str],
    background: list[dict[str, Any]],
    interrupted: bool,
    failure: SendError | None,
    synthetic: dict[str, Any] | None,
    schedule: Schedule | None,
    lateness: LatenessRecorder | None,
) -> dict[str, Any]:
    scenario = prepared.scenario
    profiles = []
    for pid in sorted(stats.profiles):
        item = prepared.usable[pid]
        profiles.append(
            {
                "id": pid,
                "revision": item.profile.revision,
                "sha256": item.sha256,
                "source": item.source,
            }
        )
    sink_record: dict[str, Any] = {"type": sink.type, "target": sink_target}
    if target_name:
        sink_record["name"] = target_name
    if sink.type == "http":
        sink_record["events_accepted"] = sink.sent  # type: ignore[attr-defined]
        sink_record["events_failed"] = sink.failed  # type: ignore[attr-defined]
    record: dict[str, Any] = {
        "run_id": run_dir.name,
        "kind": "scenario",
        "mode": "realtime" if schedule is not None else "backfill",
        "synthlog_version": __version__,
        "run_at": _iso(run_at),  # the only value that differs from run to run
        "seed": seed,
        "scenario": {
            "id": scenario.id,
            "file": prepared.path.name,
            "start": _iso(scenario.start),
            "duration": scenario.duration,
        },
        "environment": {"id": prepared.environment.id, "file": prepared.env_path.name},
        "status": "interrupted" if interrupted else "failed" if failure else "completed",
        "interrupted": interrupted,
        "profiles": profiles,
        "sink": sink_record,
        "counts": {
            "total": stats.total,
            "by_device": dict(sorted(stats.by_device.items())),
            "by_event_type": dict(sorted(stats.by_event_type.items())),
            "by_step": stats.by_step,
            "by_label": dict(sorted(stats.by_label.items())),
        },
        "background": {"events": sum(b["events"] for b in background), "items": background},
        "warnings": warnings,
        "errors": [{"type": type(failure).__name__, "message": failure.message}] if failure else [],
    }
    if schedule is not None:
        assert lateness is not None
        # after "run_at": the run's own times, not the scenario's
        record["speed"] = schedule.speed
        record["t0"] = _iso(schedule.t0)
        record["realtime"] = lateness.summary()
    if synthetic:
        record["synthetic"] = synthetic
    return record
