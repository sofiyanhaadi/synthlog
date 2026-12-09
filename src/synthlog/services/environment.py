"""Environment files, minimal reader (the full model and `env check` come with Mode 2)."""

from __future__ import annotations

from pathlib import Path

from pydantic import ValidationError

from synthlog.config import error_path, load_yaml_mapping
from synthlog.errors import InputError, ValidationFailed
from synthlog.models.environment import EnvironmentFile


def find_environment(ref: str, workspace_dir: Path) -> Path:
    """An environment file: a path (relative to the workspace, then to the cwd)."""
    path = Path(ref).expanduser()
    candidates = [path] if path.is_absolute() else [workspace_dir / path, Path.cwd() / path]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise InputError(f"environment file not found: {ref}")


def load_environment(ref: str, workspace_dir: Path) -> EnvironmentFile:
    path = find_environment(ref, workspace_dir)
    data = load_yaml_mapping(path)
    try:
        return EnvironmentFile.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        raise ValidationFailed(
            f"{path.name}: {first['msg'].removeprefix('Value error, ')}", path=error_path(exc)
        ) from exc


def source_ips_from(ref: str | None, workspace_dir: Path) -> dict[str, str] | None:
    """Device id or hostname (lower case) to `source_ip` from `--env`, or None without one."""
    if ref is None:
        return None
    return load_environment(ref, workspace_dir).source_ips()
