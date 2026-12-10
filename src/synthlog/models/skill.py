"""Result models of `synthlog skill`."""

from __future__ import annotations

from pydantic import BaseModel, Field


class SkillInstall(BaseModel):
    """What `skill install` did."""

    target: str = Field(description="claude or agents.")
    path: str = Field(description="The skill folder (claude) or the AGENTS.md file (agents).")
    action: str = Field(description="installed, updated or unchanged.")
    files: list[str] = Field(description="Files installed, relative to `path` for claude.")


class SkillShow(BaseModel):
    """One shipped skill file."""

    name: str
    path: str
    content: str
