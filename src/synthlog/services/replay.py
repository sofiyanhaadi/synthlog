"""Replay service: send the lines of an existing log file again, optionally moved in time."""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from datetime import datetime
from itertools import islice
from pathlib import Path
from typing import Any

from synthlog import __version__
from synthlog.env.lab_default import Device, lab_device, override_source_ip
from synthlog.errors import InputError, RunInterrupted, SendError, SynthlogError
from synthlog.models.fire import PlanProfile
from synthlog.models.replay import ReplayDryRunResult, ReplayPlan, ReplayResult
from synthlog.output.sinks import Sink, open_sink
from synthlog.output.targets import resolve_target
from synthlog.pipeline.pacing import Clock, Interrupted, SystemClock
from synthlog.pipeline.replay import (
    Analysis,
    ReplayAborted,
    ReplayStats,
    Source,
    analyze,
    delta_seconds,
    line_zone,
    loop_period,
    run_replay,
)
from synthlog.pipeline.retime import Retimer, detect_representation
from synthlog.profiles import loader
from synthlog.profiles.schema import Profile
from synthlog.services import environment as environment_service
from synthlog.services import identity as identity_service
from synthlog.services import samples as samples_service
from synthlog.services.fire import (
    Timing,
    _iso,
    _new_run_dir,
    _sink_label,
    check_representation,
    check_sink_representation,
    closing_warnings,
    load_approved,
    pacing_summary,
    plan_timing,
    sink_record,
    timing_record,
)
from synthlog.workspace.layout import load_workspace_config
from synthlog.workspace.resolve import resolve

_REF_PREFIXES = ("elastic-integrations@", "synthlog:samples/")
OFF, NOW, TIME = "off", "now", "time"


def read_source(source: str) -> tuple[str, str, list[str], bool]:
    """(kind, name for run.json, lines, whether bad UTF-8 was replaced) of a file or sample ref.

    Blank lines are dropped and a trailing CR is removed, as `fire` writes one event per line.
    """
    path = Path(source).expanduser()
    if path.is_file():
        kind, name = "file", str(path.resolve())
    elif source.startswith(_REF_PREFIXES):
        path, kind, name = Path(samples_service.resolve(source).path), "ref", source
    else:
        raise InputError(f"cannot read '{source}': no such file (or sample ref)")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror or exc}", path=str(path)) from exc
    replaced = False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text, replaced = data.decode("utf-8", errors="replace"), True
    text = text.removeprefix("﻿")
    lines = [part.rstrip("\r") for part in text.split("\n") if part.strip()]
    if not lines:
        raise InputError(f"{source} has no lines to replay", path=str(path))
    return kind, name, lines, replaced


def parse_retime(value: str | None, has_profile: bool) -> tuple[str, datetime | None]:
    """`--retime` to (mode, moment): mode is off, now or time; moment is the ISO 8601 time."""
    if value is None:
        return (NOW, None) if has_profile else (OFF, None)
    word = value.strip().lower()
    if word in (OFF, NOW):
        mode, moment = word, None
    else:
        try:
            mode, moment = TIME, datetime.fromisoformat(value.strip())
        except ValueError:
            raise InputError(
                f"invalid --retime '{value}'; use off, now or an ISO 8601 time such as "
                "2026-12-09T10:00:00+07:00"
            ) from None
    if mode != OFF and not has_profile:
        raise InputError(
            f"--retime {value} needs --profile, which says where the time fields are; "
            "without a profile only --retime off is available"
        )
    return mode, moment


@dataclass
class _Prepared:
    workspace_dir: Path
    kind: str
    name: str
    lines: list[str]
    utf8_replaced: bool
    item: loader.LoadedProfile | None
    representation: str | None
    mode: str
    moment: datetime | None
    analysis: Analysis | None
    retimer: Retimer | None
    zone_period: int
    loop: bool
    limit: int | None  # lines to send at most
    timing: Timing | None
    sink: Sink
    target_name: str | None
    device_id: str
    clock: Clock
    identity: str = "default"
    device: Device | None = None  # the lab device of --profile, with --env applied

    @property
    def profile(self) -> Profile | None:
        return self.item.profile if self.item else None

    @property
    def not_retimed(self) -> int:
        return len(self.lines) - self.analysis.retimable if self.analysis else 0

    def source(self) -> Source:
        """The lines to send; a fresh one per use because `now` is taken when sending starts."""
        first_delta = None
        if self.analysis is not None and self.profile is not None:
            analysis = self.analysis
            zone = line_zone(analysis, self.profile.time.tz == "utc", self.moment)

            def first_delta() -> int:  # type: ignore[misc]
                target = self.moment if self.moment is not None else self.clock.now()
                return delta_seconds(analysis, zone, target)

        return Source(
            self.lines, self.retimer, self.analysis, self.zone_period, self.loop, first_delta
        )


def _prepare(
    source: str,
    *,
    profile_id: str | None,
    retime: str | None,
    loop: bool,
    rate: str | None,
    count: int | None,
    duration: str | None,
    representation: str | None,
    out: str,
    allow_draft: bool,
    workspace: str | None,
    clock: Clock,
    identity: str | None = None,
    env: str | None = None,
) -> _Prepared:
    if count is not None and count < 1:
        raise InputError("--count must be at least 1")
    mode, moment = parse_retime(retime, profile_id is not None)
    if rate is None and duration is not None:
        raise InputError("--duration needs --rate (it limits a realtime run)")
    if loop and rate is None and count is None:
        raise InputError("--loop without --rate needs --count: it would never stop")
    ref = resolve(workspace)
    workspace_dir = Path(ref.path)
    item = load_approved(profile_id, workspace_dir, allow_draft) if profile_id else None
    if representation is not None:
        if item is None:
            raise InputError("--representation needs --profile")
        representation = check_representation(item.profile, representation)
    kind, name, lines, replaced = read_source(source)
    analysis = retimer = None
    period = 0
    if item is not None and mode != OFF:
        representation = representation or detect_representation(item.profile, lines[0])
        retimer = Retimer(item.profile, representation)
        analysis = analyze(retimer, lines)
        if analysis.retimable == 0:
            raise SynthlogError(
                f"none of the {len(lines)} line(s) of {source} could be retimed with profile "
                f"{item.profile.id}; is it the right --profile (or --representation)?"
            )
        zone = line_zone(analysis, item.profile.time.tz == "utc", moment)
        period = loop_period(analysis, zone) if loop else 0
    timing = None
    limit = count
    if rate is not None:
        available = count if loop else min(count or len(lines), len(lines))
        timing = plan_timing(
            count=available,
            rate=rate,
            duration=duration,
            pattern=None,
            start=None,
            now=clock.now(),
        )
        limit = timing.total
    targets = load_workspace_config(workspace_dir).targets if out.startswith("@") else {}
    uri, target_name = resolve_target(out, targets)
    sink = open_sink(uri, workspace_dir)  # validates --out before anything is written
    check_sink_representation(sink, representation)
    id_mode = identity_service.parse_identity(identity)
    source_ips = environment_service.source_ips_from(env, workspace_dir)
    device = (
        override_source_ip(lab_device(item.profile, random.Random(1)), source_ips) if item else None
    )
    if id_mode == identity_service.BIND and device is None:
        raise InputError(
            "--identity bind needs --profile: it names the device whose source_ip is used"
        )
    device_id = device.id if device else "replay"
    return _Prepared(
        workspace_dir,
        kind,
        name,
        lines,
        replaced,
        item,
        representation if retimer else None,
        mode,
        moment,
        analysis,
        retimer,
        period,
        loop,
        limit,
        timing,
        sink,
        target_name,
        device_id,
        clock,
        id_mode,
        device,
    )


def _retime_record(prep: _Prepared, stats: ReplayStats | None) -> dict[str, Any]:
    record: dict[str, Any] = {"mode": prep.mode}
    if prep.mode != OFF:
        record["target"] = prep.moment.isoformat() if prep.moment is not None else None
        record["delta_seconds"] = stats.delta_seconds if stats else None
        if prep.loop:
            record["loop_period_seconds"] = prep.zone_period
    return record


def dry_run(
    source: str,
    *,
    profile_id: str | None = None,
    retime: str | None = None,
    loop: bool = False,
    rate: str | None = None,
    count: int | None = None,
    duration: str | None = None,
    representation: str | None = None,
    out: str = "-",
    allow_draft: bool = False,
    samples: int = 3,
    workspace: str | None = None,
    identity: str | None = None,
    env: str | None = None,
    clock: Clock | None = None,
) -> ReplayDryRunResult:
    """Validate like `replay` and show the plan and the first lines. Sends nothing."""
    if samples < 0:
        raise InputError("--samples must not be negative")
    prep = _prepare(
        source,
        profile_id=profile_id,
        retime=retime,
        loop=loop,
        rate=rate,
        count=count,
        duration=duration,
        representation=representation,
        out=out,
        allow_draft=allow_draft,
        workspace=workspace,
        clock=clock or SystemClock(),
        identity=identity,
        env=env,
    )
    stats = ReplayStats(prep.device_id)
    shown = prep.limit if prep.limit is not None else samples
    first = [text for text, _ in islice(prep.source().stream(stats), min(samples, shown))]
    profile = prep.profile
    plan = ReplayPlan(
        target=_sink_label(prep.sink),
        target_name=prep.target_name,
        source=prep.name,
        lines=len(prep.lines),
        profile=PlanProfile(
            id=profile.id,
            revision=profile.revision,
            status=profile.status,
            vendor=profile.vendor,
            product=profile.product,
            log_type=profile.log_type,
        )
        if profile
        else None,
        representation=prep.representation,
        retime=_retime_record(prep, stats),
        loop=prep.loop,
        count=prep.limit,
        not_retimed=prep.not_retimed,
        pacing=prep.timing.plan() if prep.timing else None,
        identity=identity_service.plan_identity(
            prep.identity, prep.sink, [prep.device] if prep.device else [], check=True
        ),
    )
    return ReplayDryRunResult(plan=plan, samples=first)


def replay(
    source: str,
    *,
    profile_id: str | None = None,
    retime: str | None = None,
    loop: bool = False,
    rate: str | None = None,
    count: int | None = None,
    duration: str | None = None,
    representation: str | None = None,
    out: str = "-",
    allow_draft: bool = False,
    workspace: str | None = None,
    identity: str | None = None,
    env: str | None = None,
    clock: Clock | None = None,
) -> ReplayResult:
    """Replay a file or sample ref; with `rate` the lines are paced in wall-clock time."""
    clock = clock or SystemClock()
    prep = _prepare(
        source,
        profile_id=profile_id,
        retime=retime,
        loop=loop,
        rate=rate,
        count=count,
        duration=duration,
        representation=representation,
        out=out,
        allow_draft=allow_draft,
        workspace=workspace,
        clock=clock,
        identity=identity,
        env=env,
    )
    sink = prep.sink
    devices = [prep.device] if prep.device else []
    id_plan = identity_service.plan_identity(prep.identity, sink, devices, check=True)
    try:
        warnings = identity_service.apply_identity(id_plan, sink, devices)
    except InputError:
        sink.close()
        raise
    started = clock.now()
    run_dir = _new_run_dir(prep.workspace_dir / "runs", started, "replay")
    stats = ReplayStats(prep.device_id, prep.profile.id if prep.profile else "")
    failure: SendError | None = None
    interrupted = False
    pacer = prep.timing.pacer(clock) if prep.timing else None
    began = clock.monotonic()
    try:
        run_replay(prep.source(), sink, stats, limit=prep.limit, pacer=pacer)
    except ReplayAborted as aborted:
        failure = aborted.cause
    except Interrupted:
        interrupted = True
    finally:
        sink.close()
    warnings += closing_warnings(sink)
    finished = clock.now()
    profile = prep.profile
    record: dict[str, Any] = {
        "run_id": run_dir.name,
        "kind": "replay",
        "synthlog_version": __version__,
        "started_at": _iso(started),
        "finished_at": _iso(finished),
        "source": {"type": prep.kind, "value": prep.name, "lines": len(prep.lines)},
        "loop": prep.loop,
        "loops": stats.loops,
        "count_limit": count,
        "retime": _retime_record(prep, stats),
        "interrupted": interrupted,
        **timing_record(prep.timing, pacer, started, clock.monotonic() - began),
        "profile": {
            "id": profile.id,
            "revision": profile.revision,
            "sha256": prep.item.sha256,  # type: ignore[union-attr]
            "source": prep.item.source,  # type: ignore[union-attr]
            "representation": prep.representation,
        }
        if profile and prep.item
        else None,
        "sink": sink_record(sink, prep.target_name),
        "identity": identity_service.identity_record(id_plan),
        "devices": [
            {
                "id": prep.device_id,
                "hostname": prep.device.hostname,
                "source_ip": prep.device.source_ip,
            }
            if prep.identity == identity_service.BIND and prep.device
            else {"id": prep.device_id}
        ],
        "counts": {
            "total": stats.total,
            "by_device": {prep.device_id: stats.total} if stats.total else {},
            "not_retimed": stats.not_retimed,
        },
        "errors": [{"type": type(failure).__name__, "message": failure.message}] if failure else [],
    }
    if prep.utf8_replaced:
        record["utf8_replaced"] = True
    (run_dir / "run.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    result = ReplayResult(
        run_id=run_dir.name,
        run_dir=str(run_dir),
        events=stats.total,
        lines=len(prep.lines),
        loops=stats.loops,
        not_retimed=stats.not_retimed,
        source=prep.name,
        profile=profile.id if profile else None,
        retime=record["retime"],
        sink=_sink_label(sink),
        target_name=prep.target_name,
        outputs=sink.outputs,
        interrupted=interrupted,
        pacing=pacing_summary(record),
        identity=prep.identity,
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
