"""Workspace services: init, list, show, forget, current."""

from __future__ import annotations

from pathlib import Path

from synthlog.config import get_home, load_config
from synthlog.errors import InputError
from synthlog.models.workspace import (
    WorkspaceCopyResult,
    WorkspaceEntry,
    WorkspaceForgetResult,
    WorkspaceInitResult,
    WorkspaceList,
    WorkspaceRef,
    WorkspaceShow,
)
from synthlog.workspace import registry
from synthlog.workspace.copy import copy_workspace
from synthlog.workspace.layout import CONFIG_NAME, create, load_workspace_config
from synthlog.workspace.resolve import resolve
from synthlog.workspace.show import last_run_time
from synthlog.workspace.show import show as read_show


def init(
    name: str,
    path: str | None = None,
    description: str = "",
    source: str | None = None,
) -> WorkspaceInitResult | WorkspaceCopyResult:
    folder = Path(path) if path else get_home() / name
    if source is not None:
        if description:
            raise InputError("--description cannot be combined with --from; edit synthlog.yaml")
        report = copy_workspace(name, source, folder)
        return WorkspaceCopyResult(
            name=name,
            path=str(report.folder),
            source=str(report.source),
            copied=report.copied,
            skipped=report.skipped,
        )
    created = create(name, folder, description)
    return WorkspaceInitResult(name=name, path=str(created))


def _last_run(folder: Path) -> str | None:
    runs = folder / "runs"
    if not runs.is_dir():
        return None
    dirs = [d for d in runs.iterdir() if d.is_dir()]
    return max(dirs, key=lambda d: d.stat().st_mtime).name if dirs else None


def list_workspaces() -> WorkspaceList:
    load_config()
    entries = []
    for name, raw in registry.load().items():
        folder = Path(raw)
        exists = (folder / CONFIG_NAME).is_file()
        description = load_workspace_config(folder).description if exists else ""
        entries.append(
            WorkspaceEntry(
                name=name,
                description=description,
                path=raw,
                exists=exists,
                last_run=_last_run(folder) if exists else None,
                last_run_at=last_run_time(folder) if exists else None,
            )
        )
    return WorkspaceList(home=str(get_home()), workspaces=entries)


def show(name: str | None = None, runs: int = 5) -> WorkspaceShow:
    """`workspace show`: the named workspace (a registered name or a path), else the active one."""
    if runs < 0:
        raise InputError("--runs must not be negative")
    load_config()
    return read_show(Path(resolve(name).path), runs=runs)


def forget(name: str) -> WorkspaceForgetResult:
    entries = registry.load()
    if name not in entries:
        raise InputError(f"unknown workspace '{name}'")
    path = entries.pop(name)
    registry.save(entries)
    return WorkspaceForgetResult(name=name, path=path)


def current(explicit: str | None = None) -> WorkspaceRef:
    return resolve(explicit)
