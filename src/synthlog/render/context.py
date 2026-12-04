"""Render context: one mapping per event with the roots a profile can reference.

Roots are `device`, `host`, `user`, `activity`, `event` (fields already rendered in this
event), `env` and `run`. Keys inside a root are flat and may contain dots (`src.ip`).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

Context = dict[str, Mapping[str, Any]]


def build_context(
    *,
    device: Mapping[str, Any],
    activity: Mapping[str, Any],
    event: Mapping[str, Any],
    env: Mapping[str, Any] | None = None,
    run: Mapping[str, Any] | None = None,
    host: Mapping[str, Any] | None = None,
    user: Mapping[str, Any] | None = None,
) -> Context:
    return {
        "device": device,
        "host": host or {},
        "user": user or {},
        "activity": activity,
        "event": event,
        "env": env or {},
        "run": run or {},
    }


def lookup(context: Context, ref: str) -> Any:
    """Value of `<root>.<name>`; None when the root or the key is missing."""
    root, _, name = ref.partition(".")
    values = context.get(root)
    return None if values is None else values.get(name)
