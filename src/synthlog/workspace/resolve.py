"""Active workspace resolution: --workspace, SYNTHLOG_WORKSPACE, cwd, then `default`."""

from __future__ import annotations

import os
from pathlib import Path

from synthlog.config import get_home, load_config
from synthlog.errors import InputError
from synthlog.models.workspace import WorkspaceRef
from synthlog.workspace import registry
from synthlog.workspace.layout import CONFIG_NAME, create, load_workspace_config

WORKSPACE_ENV = "SYNTHLOG_WORKSPACE"
DEFAULT_NAME = "default"


def _from_value(value: str, source: str) -> WorkspaceRef:
    entries = registry.load()
    if value in entries:
        folder = Path(entries[value])
        if not (folder / CONFIG_NAME).is_file():
            raise InputError(f"workspace '{value}' is registered but {folder} has no {CONFIG_NAME}")
        load_workspace_config(folder)
        return WorkspaceRef(name=value, path=str(folder), source=source)
    folder = Path(value).expanduser()
    if (folder / CONFIG_NAME).is_file():
        folder = folder.resolve()
        cfg = load_workspace_config(folder)
        return WorkspaceRef(name=cfg.name, path=str(folder), source=source)
    raise InputError(
        f"unknown workspace '{value}': not a registered name or a folder containing {CONFIG_NAME}"
    )


def resolve_selected(explicit: str | None = None) -> WorkspaceRef | None:
    """Rules 1-3 only: a workspace the user selected or is standing in, else None.

    Library-level commands use this so they never create the `default` workspace.
    """
    load_config()  # fail early on a malformed config.yaml
    if explicit:
        return _from_value(explicit, "flag")
    env = os.environ.get(WORKSPACE_ENV)
    if env:
        return _from_value(env, "env")
    cwd = Path.cwd().resolve()
    for folder in (cwd, *cwd.parents):
        if (folder / CONFIG_NAME).is_file():
            cfg = load_workspace_config(folder)
            return WorkspaceRef(name=cfg.name, path=str(folder), source="cwd")
    return None


def resolve(explicit: str | None = None) -> WorkspaceRef:
    selected = resolve_selected(explicit)
    if selected is not None:
        return selected
    entries = registry.load()
    if DEFAULT_NAME in entries:
        return _from_value(DEFAULT_NAME, "default")
    folder = get_home() / DEFAULT_NAME
    if (folder / CONFIG_NAME).is_file():
        entries[DEFAULT_NAME] = str(folder.resolve())
        registry.save(entries)
    else:
        create(DEFAULT_NAME, folder, "Default workspace")
    return _from_value(DEFAULT_NAME, "default")
