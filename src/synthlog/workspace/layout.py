"""Workspace folder layout, creation and `synthlog.yaml` loading."""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from pydantic import ValidationError

from synthlog.config import error_path, load_yaml_mapping
from synthlog.errors import InputError, ValidationFailed
from synthlog.models.workspace import WorkspaceConfig
from synthlog.workspace import registry

CONFIG_NAME = "synthlog.yaml"
SUBDIRS = ("environments", "streams", "scenarios", "profiles", "runs")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def load_workspace_config(folder: Path) -> WorkspaceConfig:
    data = load_yaml_mapping(folder / CONFIG_NAME)
    try:
        return WorkspaceConfig.model_validate(data)
    except ValidationError as exc:
        raise ValidationFailed(
            f"{CONFIG_NAME}: {exc.errors()[0]['msg']}", path=error_path(exc)
        ) from exc


def create(name: str, folder: Path, description: str = "") -> Path:
    """Create the workspace layout in `folder` and register it."""
    if not NAME_RE.match(name):
        raise InputError(
            f"invalid workspace name '{name}': use lowercase letters, digits, '-' or '_' "
            "(1-64 chars, starting with a letter or digit)"
        )
    entries = registry.load()
    if name in entries:
        raise InputError(f"workspace '{name}' already exists at {entries[name]}")
    folder = folder.expanduser().resolve()
    if folder.exists() and (not folder.is_dir() or any(folder.iterdir())):
        raise InputError(f"target folder is not empty: {folder}")
    folder.mkdir(parents=True, exist_ok=True)
    for sub in SUBDIRS:
        (folder / sub).mkdir(exist_ok=True)
    cfg = WorkspaceConfig(name=name, description=description)
    (folder / CONFIG_NAME).write_text(
        yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False), encoding="utf-8"
    )
    (folder / ".gitignore").write_text("runs/\n", encoding="utf-8")
    entries[name] = str(folder)
    registry.save(entries)
    return folder
