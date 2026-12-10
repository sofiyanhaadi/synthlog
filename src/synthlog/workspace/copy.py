"""`workspace init NAME --from SRC`: a standalone copy of a workspace, without its runs."""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from synthlog.errors import InputError
from synthlog.workspace import registry
from synthlog.workspace.layout import (
    CONFIG_NAME,
    NAME_RE,
    SUBDIRS,
    load_workspace_config,
)

COPIED_DIRS = ("environments", "streams", "scenarios", "profiles")
_REGENERATED = ("runs", ".gitignore")  # never copied, and not worth reporting
_NAME_LINE = re.compile(r"^name\s*:.*$", re.MULTILINE)


@dataclass
class CopyReport:
    folder: Path
    source: Path
    copied: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def find_source(source: str) -> Path:
    """A registered workspace name, or a folder that contains `synthlog.yaml`."""
    entries = registry.load()
    if source in entries:
        folder = Path(entries[source])
    else:
        folder = Path(source).expanduser()
    if not (folder / CONFIG_NAME).is_file():
        raise InputError(
            f"unknown source workspace '{source}': not a registered name or a folder "
            f"containing {CONFIG_NAME}"
        )
    load_workspace_config(folder)
    return folder.resolve()


def _rewrite_name(text: str, name: str) -> str:
    """Set `name:` and keep the rest (comments included) as written."""
    new, count = _NAME_LINE.subn(f"name: {name}", text, count=1)
    if count and yaml.safe_load(new).get("name") == name:
        return new
    data = yaml.safe_load(text) or {}
    data["name"] = name
    return yaml.safe_dump(data, sort_keys=False)


def _copy_tree(src: Path, dst: Path, root: Path, report: CopyReport) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for entry in sorted(src.iterdir()):
        rel = entry.relative_to(root).as_posix()
        if entry.is_symlink():
            report.skipped.append(f"{rel} (symlink)")
        elif entry.is_dir():
            _copy_tree(entry, dst / entry.name, root, report)
        elif entry.is_file():
            shutil.copyfile(entry, dst / entry.name)  # a plain file, no metadata or links
            report.copied.append(rel)
        else:
            report.skipped.append(rel)


def copy_workspace(name: str, source: str, folder: Path) -> CopyReport:
    """Create and register workspace `name` in `folder` as a copy of `source`."""
    if not NAME_RE.match(name):
        raise InputError(
            f"invalid workspace name '{name}': use lowercase letters, digits, '-' or '_' "
            "(1-64 chars, starting with a letter or digit)"
        )
    entries = registry.load()
    if name in entries:
        raise InputError(f"workspace '{name}' already exists at {entries[name]}")
    src = find_source(source)
    folder = folder.expanduser().resolve()
    if folder == src or folder.is_relative_to(src):
        raise InputError(f"target folder is inside the source workspace: {folder}")
    if folder.exists() and (not folder.is_dir() or any(folder.iterdir())):
        raise InputError(f"target folder is not empty: {folder}")

    report = CopyReport(folder=folder, source=src)
    folder.mkdir(parents=True, exist_ok=True)
    for sub in SUBDIRS:
        (folder / sub).mkdir(exist_ok=True)
    text = (src / CONFIG_NAME).read_text(encoding="utf-8")
    (folder / CONFIG_NAME).write_text(_rewrite_name(text, name), encoding="utf-8")
    report.copied.append(CONFIG_NAME)
    for sub in COPIED_DIRS:
        if (src / sub).is_dir() and not (src / sub).is_symlink():
            _copy_tree(src / sub, folder / sub, src, report)
        elif (src / sub).is_symlink():
            report.skipped.append(f"{sub} (symlink)")
    (folder / ".gitignore").write_text("runs/\n", encoding="utf-8")
    known = {CONFIG_NAME, *COPIED_DIRS, *_REGENERATED}
    for entry in sorted(src.iterdir()):
        if entry.name not in known:
            report.skipped.append(entry.name + ("/" if entry.is_dir() else ""))
    entries[name] = str(folder)
    registry.save(entries)
    return report
