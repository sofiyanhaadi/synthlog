"""Read a workspace for `workspace show`: its files, overrides, profile drift and recent runs.

Everything is read defensively. A file that cannot be parsed becomes an entry with an `error`,
and a `run.json` from an older phase may lack any field except what its kind always wrote.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from synthlog.config import load_config, load_yaml_mapping
from synthlog.models.environment import EnvironmentFile
from synthlog.models.workspace import (
    ShowDevice,
    ShowEnvironment,
    ShowHost,
    ShowOverride,
    ShowProfileChange,
    ShowRun,
    ShowScenario,
    ShowStream,
    WorkspaceShow,
)
from synthlog.profiles import loader
from synthlog.workspace.layout import load_workspace_config

_YAML = (".yaml", ".yml")
_USERINFO = re.compile(r"(?<=://)[^/@\s]*@")


def _files(folder: Path) -> list[Path]:
    if not folder.is_dir():
        return []
    return sorted(p for p in folder.iterdir() if p.suffix in _YAML and p.is_file())


def _mapping(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    try:
        return load_yaml_mapping(path), None
    except Exception as exc:  # YAML syntax, encoding or a non-mapping top level
        return None, getattr(exc, "message", None) or str(exc).splitlines()[0]


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _environment(path: Path) -> ShowEnvironment:
    data, error = _mapping(path)
    if data is None:
        return ShowEnvironment(file=path.name, error=error)
    try:
        env = EnvironmentFile.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        loc = ".".join(str(p) for p in first["loc"])
        message = first["msg"].removeprefix("Value error, ")
        return ShowEnvironment(
            file=path.name, id=_text(data.get("id")), error=f"{loc}: {message}" if loc else message
        )
    return ShowEnvironment(
        file=path.name,
        id=env.id,
        devices=[
            ShowDevice(id=d.id, profile_family=d.profile_family, source_ip=d.source_ip)
            for d in env.devices
        ],
        hosts=[ShowHost(name=h.name, ip=h.ip, role=h.role, agents=h.agents) for h in env.hosts],
    )


def _stream(path: Path) -> ShowStream:
    data, error = _mapping(path)
    if data is None:
        return ShowStream(file=path.name, error=error)
    sources = data.get("sources")
    profiles = (
        [s["profile"] for s in sources if isinstance(s, dict) and isinstance(s.get("profile"), str)]
        if isinstance(sources, list)
        else []
    )
    return ShowStream(
        file=path.name,
        id=_text(data.get("id")),
        description=_text(data.get("description")) or "",
        profiles=profiles,
    )


def _scenario(path: Path) -> ShowScenario:
    data, error = _mapping(path)
    if data is None:
        return ShowScenario(file=path.name, error=error)
    return ShowScenario(
        file=path.name, id=_text(data.get("id")), environment=_text(data.get("environment"))
    )


def hide_credentials(uri: str) -> str:
    """A target as written, except `user:password@` in a URL. `token_env=NAME` stays: it is
    the name of a variable, never its value."""
    return _USERINFO.sub("***@", uri)


# --- runs -----------------------------------------------------------------------------------


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _read_run(folder: Path) -> dict[str, Any] | None:
    try:
        data = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _run_time(folder: Path, record: dict[str, Any] | None) -> datetime:
    """When the run happened: from run.json, else the folder's modification time."""
    if record:
        for key in ("started_at", "run_at"):
            parsed = _parse_time(record.get(key))
            if parsed:
                return parsed
    return datetime.fromtimestamp(folder.stat().st_mtime, UTC)


def _run_folders(workspace_dir: Path) -> list[tuple[datetime, Path, dict[str, Any] | None]]:
    runs = workspace_dir / "runs"
    if not runs.is_dir():
        return []
    found = []
    for folder in runs.iterdir():
        if folder.is_dir():
            record = _read_run(folder)
            found.append((_run_time(folder, record), folder, record))
    return sorted(found, key=lambda item: (item[0], item[1].name), reverse=True)


def last_run_time(workspace_dir: Path) -> str | None:
    """Time of the newest run, for `workspace list`."""
    runs = workspace_dir / "runs"
    if not runs.is_dir():
        return None
    folders = [d for d in runs.iterdir() if d.is_dir()]
    if not folders:
        return None
    newest = max(folders, key=lambda d: d.stat().st_mtime)
    return _run_time(newest, _read_run(newest)).isoformat()


def _recorded_profiles(record: dict[str, Any]) -> list[dict[str, Any]]:
    """The `{id, revision, sha256, source}` entries a run.json holds, whatever its kind."""
    items: list[Any] = [record.get("profile")]
    profiles = record.get("profiles")
    if isinstance(profiles, list):
        items += profiles
    sources = record.get("sources")
    if isinstance(sources, list):
        items += [s.get("profile") for s in sources if isinstance(s, dict)]
    return [i for i in items if isinstance(i, dict) and isinstance(i.get("id"), str)]


def _subject(record: dict[str, Any]) -> str | None:
    for key in ("scenario", "stream"):
        value = record.get(key)
        if isinstance(value, dict) and isinstance(value.get("id"), str):
            return value["id"]
    profile = record.get("profile")
    if isinstance(profile, dict) and isinstance(profile.get("id"), str):
        return profile["id"]
    source = record.get("source")
    if isinstance(source, dict) and isinstance(source.get("value"), str):
        return source["value"]
    return None


def _sink_label(record: dict[str, Any]) -> str | None:
    sink = record.get("sink")
    if not isinstance(sink, dict):
        return None
    name, kind, target = sink.get("name"), sink.get("type"), sink.get("target")
    label = f"{kind}:{target}" if kind and target else _text(kind) or _text(target)
    return f"@{name} ({label})" if name and label else f"@{name}" if name else label


def _run_entry(folder: Path, record: dict[str, Any] | None, when: datetime) -> ShowRun:
    if record is None:
        return ShowRun(
            run_id=folder.name, kind="unknown", time=when.isoformat(), status="incomplete"
        )
    kind = record.get("kind")
    errors = [
        str(e.get("message", e.get("type", e))) if isinstance(e, dict) else str(e)
        for e in record.get("errors") or []
    ]
    counts = record.get("counts")
    total = counts.get("total") if isinstance(counts, dict) else None
    status = record.get("status")
    if not isinstance(status, str):
        status = "interrupted" if record.get("interrupted") else "failed" if errors else "completed"
    return ShowRun(
        run_id=_text(record.get("run_id")) or folder.name,
        kind="run" if kind == "scenario" else _text(kind) or "unknown",
        subject=_subject(record),
        time=when.isoformat(),
        sink=_sink_label(record),
        lines=total if isinstance(total, int) else None,
        status=status,
        errors=errors,
    )


# --- profiles -------------------------------------------------------------------------------


def _profile_state(
    workspace_dir: Path,
    runs: list[tuple[datetime, Path, dict[str, Any] | None]],
) -> tuple[list[ShowOverride], list[str], int, list[ShowProfileChange]]:
    library = load_config().library
    overrides_dir = workspace_dir / "profiles"
    effective, invalid = loader.discover(library, overrides_dir)
    library_ids = set(loader.discover(library)[0])
    overrides = [
        ShowOverride(
            id=item.profile.id,
            file=item.path.relative_to(overrides_dir).as_posix(),
            revision=item.profile.revision,
            status=item.profile.status,
            shadows_library=item.profile.id in library_ids,
        )
        for item in effective.values()
        if item.source == "workspace"
    ]
    errors = [
        f"{bad.path.relative_to(overrides_dir).as_posix()}: {bad.message}"
        for bad in invalid
        if bad.path.is_relative_to(overrides_dir)
    ]
    # the newest run that used each profile decides what "since the last run" is
    recorded: dict[str, tuple[str, dict[str, Any]]] = {}
    for _when, folder, record in runs:  # newest first
        for entry in _recorded_profiles(record or {}):
            recorded.setdefault(entry["id"], (folder.name, entry))
    changes = []
    for pid, (run_id, entry) in sorted(recorded.items()):
        old_revision = entry.get("revision") if isinstance(entry.get("revision"), int) else None
        current = effective.get(pid)
        if current is None:
            changes.append(
                ShowProfileChange(
                    id=pid,
                    state="missing",
                    run_id=run_id,
                    old_revision=old_revision,
                    old_source=_text(entry.get("source")),
                )
            )
        elif entry.get("sha256") != current.sha256:
            changes.append(
                ShowProfileChange(
                    id=pid,
                    state="changed",
                    run_id=run_id,
                    old_revision=old_revision,
                    new_revision=current.profile.revision,
                    old_source=_text(entry.get("source")),
                    new_source=current.source,
                )
            )
    return sorted(overrides, key=lambda o: o.id), sorted(errors), len(recorded), changes


def show(folder: Path, *, runs: int = 5) -> WorkspaceShow:
    """Everything `workspace show` reports about the workspace in `folder`."""
    config = load_workspace_config(folder)
    history = _run_folders(folder)
    overrides, profile_errors, used, changes = _profile_state(folder, history)
    return WorkspaceShow(
        name=config.name,
        path=str(folder),
        description=config.description,
        environments=[_environment(p) for p in _files(folder / "environments")],
        streams=[_stream(p) for p in _files(folder / "streams")],
        scenarios=[_scenario(p) for p in _files(folder / "scenarios")],
        defaults=config.defaults,
        targets={name: hide_credentials(uri) for name, uri in config.targets.items()},
        overrides=overrides,
        profile_errors=profile_errors,
        profiles_used=used,
        profile_changes=changes,
        runs=[_run_entry(f, r, when) for when, f, r in history[: max(runs, 0)]],
        runs_total=len(history),
    )


__all__ = ["hide_credentials", "last_run_time", "show"]
