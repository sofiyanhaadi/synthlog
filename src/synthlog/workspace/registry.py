"""Registry of known workspaces: `<home>/workspaces.yaml` (name -> absolute path)."""

from __future__ import annotations

from pathlib import Path

import yaml

from synthlog.config import get_home, load_yaml_mapping
from synthlog.errors import ValidationFailed

REGISTRY_FILE = "workspaces.yaml"


def _file() -> Path:
    return get_home() / REGISTRY_FILE


def load() -> dict[str, str]:
    path = _file()
    if not path.is_file():
        return {}
    data = load_yaml_mapping(path)
    for key, value in data.items():
        if not isinstance(value, str):
            raise ValidationFailed(
                f"{REGISTRY_FILE}: path of '{key}' must be a string", path=str(key)
            )
    return {str(k): v for k, v in data.items()}


def save(entries: dict[str, str]) -> None:
    path = _file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        yaml.safe_dump(dict(sorted(entries.items())), sort_keys=False), encoding="utf-8"
    )
