"""Skill service: `synthlog skill install` and `synthlog skill show` (SPEC 5.4, Task 29).

Library-only: no workspace is needed or resolved.
"""

from __future__ import annotations

from pathlib import Path

from synthlog import __version__
from synthlog import skill as files
from synthlog.errors import InputError
from synthlog.models.skill import SkillInstall, SkillShow

TARGETS = ("claude", "agents")


def _base(global_: bool, path: str | None) -> Path:
    if global_ and path is not None:
        raise InputError("use either --global or --path, not both")
    if global_:
        return Path.home()
    if path is None:
        return Path.cwd()
    base = Path(path).expanduser()
    if not base.is_dir():
        raise InputError(f"--path {path} is not an existing folder")
    return base


def install(
    target: str = "claude", *, global_: bool = False, path: str | None = None, force: bool = False
) -> SkillInstall:
    """Install the skill for Claude Code (a folder) or into AGENTS.md (a managed section)."""
    if target not in TARGETS:
        raise InputError(f"unknown --target '{target}'; use claude or agents")
    if target == "agents" and global_:
        raise InputError(
            "--global is not supported with --target agents; run it in the project folder"
        )
    base = _base(global_, path)
    shipped = files.shipped_files()
    if target == "agents":
        agents_md = base / "AGENTS.md"
        action = files.install_agents(agents_md, shipped["SKILL.md"])
        return SkillInstall(target=target, path=str(agents_md), action=action, files=["AGENTS.md"])
    folder = base / ".claude" / "skills" / "synthlog"
    action, listed = files.install_claude(folder, shipped, __version__, force)
    return SkillInstall(target=target, path=str(folder), action=action, files=listed)


def show(name: str = "SKILL") -> SkillShow:
    """The content of SKILL.md or one reference (`mode1`, `mode2`, `profiles`, ...)."""
    names = files.show_names()
    by_lower = {n.lower(): n for n in names}
    key = by_lower.get(name.lower())
    if key is None:
        raise InputError(f"unknown skill file '{name}'; use one of: {', '.join(names)}")
    path = files.skill_root() / names[key]
    return SkillShow(name=key, path=str(path), content=path.read_text(encoding="utf-8"))
