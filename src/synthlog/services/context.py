"""Context shared by all commands: home folder (never created here)."""

from __future__ import annotations

from synthlog.config import get_home


def home_path() -> str:
    return str(get_home())
