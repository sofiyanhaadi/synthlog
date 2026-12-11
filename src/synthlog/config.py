"""Home folder and global configuration (`config.yaml`)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

import synthlog
from synthlog.errors import ValidationFailed

HOME_ENV = "SYNTHLOG_HOME"
CONFIG_FILE = "config.yaml"


class GlobalConfig(BaseModel):
    """Optional keys of `<home>/config.yaml`."""

    model_config = ConfigDict(extra="forbid")

    library: Path | None = None
    samples: Path | None = None


class ResolvedConfig(BaseModel):
    home: Path
    library: Path
    samples: Path


def get_home() -> Path:
    """Return the synthlog home: `$SYNTHLOG_HOME` or `~/.synthlog` (not created)."""
    env = os.environ.get(HOME_ENV)
    return Path(env).expanduser() if env else Path.home() / ".synthlog"


def error_path(exc: ValidationError) -> str | None:
    """Dotted field path of the first validation error, or None for the document root."""
    errors = exc.errors()
    if not errors:
        return None
    parts = [str(p) for p in errors[0]["loc"]]
    return ".".join(parts) or None


def load_yaml_mapping(path: Path) -> dict[str, Any]:
    """Read a YAML file that must hold a mapping (empty file = empty mapping)."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValidationFailed(f"{path.name}: invalid YAML: {exc}", path=path.name) from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValidationFailed(f"{path.name}: expected a mapping at the top level")
    return data


def repo_root() -> Path | None:
    """The source checkout root (editable install), or None when installed as a package."""
    root = Path(synthlog.__file__).resolve().parents[2]
    return root if (root / "pyproject.toml").is_file() else None


def packaged_library() -> Path:
    """The profiles shipped inside an installed package (hatch force-include)."""
    return Path(synthlog.__file__).resolve().parent / "_profiles"


def is_packaged_library(path: Path) -> bool:
    """True when `path` is, or is inside, the read-only library shipped in the package."""
    return path.resolve().is_relative_to(packaged_library())


def _default_library(home: Path) -> Path:
    """`profiles/` of a source checkout; else the copy shipped in the package (hatch
    force-include `synthlog/_profiles`); else `<home>/profiles` (a package without it)."""
    root = repo_root()
    if root:
        return root / "profiles"
    packaged = packaged_library()
    return packaged if packaged.is_dir() else home / "profiles"


def load_config() -> ResolvedConfig:
    home = get_home()
    cfg = GlobalConfig()
    cfg_file = home / CONFIG_FILE
    if cfg_file.is_file():
        data = load_yaml_mapping(cfg_file)
        try:
            cfg = GlobalConfig.model_validate(data)
        except ValidationError as exc:
            raise ValidationFailed(
                f"{CONFIG_FILE}: {exc.errors()[0]['msg']}", path=error_path(exc)
            ) from exc
    return ResolvedConfig(
        home=home,
        library=cfg.library or _default_library(home),
        samples=cfg.samples or home / "samples",
    )
