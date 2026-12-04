"""Fire service: render events of one profile to a sink and record the run."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from synthlog import __version__
from synthlog.config import load_config
from synthlog.errors import InputError, SendError
from synthlog.models.fire import DryRunResult, FireResult
from synthlog.output.sinks import Sink, open_sink
from synthlog.output.targets import resolve_target
from synthlog.pipeline.fire import FireAborted, FireStats, run_fire
from synthlog.pipeline.plan import build_dry_run
from synthlog.profiles import loader
from synthlog.profiles.schema import Profile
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


def _new_run_dir(runs: Path, now: datetime) -> Path:
    base = f"fire-{now:%Y%m%dT%H%M%SZ}"
    runs.mkdir(parents=True, exist_ok=True)
    for n in range(1, 10_000):
        folder = runs / (base if n == 1 else f"{base}-{n}")
        try:
            folder.mkdir()
        except FileExistsError:
            continue
        return folder
    raise InputError(f"cannot create a run folder in {runs}")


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


def _prepare(
    profile_id: str,
    *,
    count: int,
    start: str | None,
    interval: float,
    representation: str | None,
    out: str,
    allow_draft: bool,
    workspace: str | None,
) -> _Prepared:
    if count < 1:
        raise InputError("--count must be at least 1")
    if interval < 0:
        raise InputError("--interval must not be negative")
    start_time = _parse_start(start)
    ref = resolve(workspace)
    workspace_dir = Path(ref.path)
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
    rep = representation or profile.format.name
    if rep not in profile.representation_names:
        raise InputError(
            f"unknown representation '{rep}'; available: {', '.join(profile.representation_names)}"
        )
    targets = load_workspace_config(workspace_dir).targets if out.startswith("@") else {}
    uri, target_name = resolve_target(out, targets)
    sink = open_sink(uri, workspace_dir)  # validates --out before anything is written
    return _Prepared(workspace_dir, item, profile, rep, start_time, sink, target_name)


def _sink_label(sink: Sink) -> str:
    if sink.type == "stdout":
        return "-"
    return f"file:{sink.target}" if sink.type == "file" else sink.target


def dry_run(
    profile_id: str,
    *,
    count: int,
    seed: int = 1,
    start: str | None = None,
    interval: float = 1.0,
    representation: str | None = None,
    out: str = "-",
    allow_draft: bool = False,
    samples: int = 3,
    workspace: str | None = None,
) -> DryRunResult:
    """Validate like `fire` and show the plan and sample lines. Opens no sink, writes nothing."""
    if samples < 0:
        raise InputError("--samples must not be negative")
    prep = _prepare(
        profile_id,
        count=count,
        start=start,
        interval=interval,
        representation=representation,
        out=out,
        allow_draft=allow_draft,
        workspace=workspace,
    )
    return build_dry_run(
        prep.profile,
        target=_sink_label(prep.sink),
        target_name=prep.target_name,
        seed=seed,
        start=prep.start,
        interval=interval,
        count=count,
        representation=prep.representation,
        samples=samples,
    )


def fire(
    profile_id: str,
    *,
    count: int,
    seed: int = 1,
    start: str | None = None,
    interval: float = 1.0,
    representation: str | None = None,
    out: str = "-",
    allow_draft: bool = False,
    workspace: str | None = None,
) -> FireResult:
    prep = _prepare(
        profile_id,
        count=count,
        start=start,
        interval=interval,
        representation=representation,
        out=out,
        allow_draft=allow_draft,
        workspace=workspace,
    )
    sink, profile, rep, start_time = prep.sink, prep.profile, prep.representation, prep.start
    started = datetime.now(UTC)
    run_dir = _new_run_dir(prep.workspace_dir / "runs", started)
    failure: SendError | None = None
    stats: FireStats | None = None
    try:
        stats = run_fire(
            profile,
            sink,
            seed=seed,
            start=start_time,
            interval=interval,
            count=count,
            representation=rep,
        )
    except FireAborted as aborted:
        stats, failure = aborted.stats, aborted.cause
    finally:
        sink.close()
    finished = datetime.now(UTC)
    device = stats.device
    sink_record: dict[str, str] = {"type": sink.type, "target": sink.target}
    if prep.target_name:
        sink_record["name"] = prep.target_name
    record = {
        "run_id": run_dir.name,
        "kind": "fire",
        "synthlog_version": __version__,
        "started_at": _iso(started),
        "finished_at": _iso(finished),
        "seed": seed,
        "start": _iso(start_time),
        "interval": interval,
        "count": count,
        "profile": {
            "id": profile.id,
            "revision": profile.revision,
            "sha256": prep.item.sha256,
            "source": prep.item.source,
            "representation": rep,
        },
        "sink": sink_record,
        "devices": [{"id": device.id, "hostname": device.hostname, "source_ip": device.source_ip}],
        "counts": {
            "total": stats.total,
            "by_device": stats.by_device,
            "by_event_type": stats.by_event_type,
        },
        "errors": [{"type": type(failure).__name__, "message": failure.message}] if failure else [],
    }
    (run_dir / "run.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    result = FireResult(
        run_id=run_dir.name,
        run_dir=str(run_dir),
        events=stats.total,
        by_event_type=stats.by_event_type,
        sink=_sink_label(sink),
        target_name=prep.target_name,
        outputs=sink.outputs,
    )
    if failure is not None:
        failure.data = result.model_dump(mode="json")
        raise failure
    return result
