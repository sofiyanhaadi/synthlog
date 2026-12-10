"""Isolation guard: a file reference written inside a workspace YAML stays in that workspace.

A scenario's `environment:` is looked up in its own workspace (or is a built-in such as
`lab-default`). Absolute paths and paths that leave the workspace folder, by `..` or through a
symlink, are refused, so two workspaces never read each other's files and a copy made with
`workspace init --from` cannot point back at its source.

Paths the user types on the command line (`--env PATH`, a scenario or stream PATH argument) are
not references and are not checked here.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from synthlog.errors import ValidationFailed
from synthlog.workspace.layout import load_workspace_config

BUILTINS = ("lab-default",)
_SUFFIXES = (".yaml", ".yml")


def _name(workspace_dir: Path) -> str:
    try:
        return load_workspace_config(workspace_dir).name
    except Exception:  # a broken synthlog.yaml must not hide the isolation error
        return workspace_dir.name


def _inside(path: Path, root: Path) -> bool:
    return path.resolve().is_relative_to(root)


def check_reference(ref: str, workspace_dir: Path, *, field: str, subdir: str) -> None:
    """Refuse `ref` before it is looked up. `subdir` is where a bare name is searched."""
    if ref in BUILTINS:
        return
    path = Path(ref)
    if ref.startswith("~") or path.is_absolute() or path.anchor:
        raise ValidationFailed(
            f"{field}: '{ref}' is an absolute path; write it relative to workspace "
            f"{_name(workspace_dir)} or use a name from {subdir}/",
            path=field,
        )
    root = workspace_dir.resolve()
    candidates = [workspace_dir / path]
    if path.name == ref:
        candidates += [workspace_dir / subdir / f"{ref}{ext}" for ext in _SUFFIXES]
    if not all(_inside(c, root) for c in candidates):
        raise ValidationFailed(
            f"{field}: '{ref}' is outside workspace {_name(workspace_dir)}", path=field
        )


def ensure_inside(found: Path, ref: str, workspace_dir: Path, *, field: str) -> None:
    """Refuse a file a lookup found outside the workspace (for example in the current folder)."""
    if not _inside(found, workspace_dir.resolve()):
        raise ValidationFailed(
            f"{field}: '{ref}' is outside workspace {_name(workspace_dir)}", path=field
        )


def find_inside(
    ref: str,
    workspace_dir: Path,
    *,
    field: str,
    subdir: str,
    find: Callable[[str, Path], Path],
) -> Path:
    """Guard `ref`, look it up with `find(ref, workspace_dir)` and guard the file found."""
    check_reference(ref, workspace_dir, field=field, subdir=subdir)
    found = find(ref, workspace_dir)
    ensure_inside(found, ref, workspace_dir, field=field)
    return found
