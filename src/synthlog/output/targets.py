"""Named targets: `--out @name` is shorthand for a URI in the workspace's `targets`."""

from __future__ import annotations

from synthlog.errors import InputError


def resolve_target(spec: str, targets: dict[str, str]) -> tuple[str, str | None]:
    """Return `(resolved --out value, target name or None)`. Plain specs pass through."""
    if not spec.startswith("@"):
        return spec, None
    name = spec[1:]
    if name in targets:
        return targets[name], name
    available = ", ".join(sorted(targets)) or "none defined in synthlog.yaml"
    raise InputError(f"unknown target '@{name}'; available: {available}")
