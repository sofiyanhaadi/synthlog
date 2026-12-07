"""JSON body: one compact JSON object per line, nested by dotted field names.

A field named `impactScope.desktopCount` becomes the key `desktopCount` inside the object
`impactScope`; keys keep the order in which the profile lists them. A field value can already
be a list or a dict (profile `list` and `object` sources), so arrays of objects need no
special field names. Scalars are written with the JSON type of the field: `int`, `float` and
`bool` as numbers and booleans, every other type as a string; `None` is `null`.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from synthlog.errors import InputError
from synthlog.profiles.schema import JsonBody


@dataclass(frozen=True)
class JsonItem:
    name: str  # dotted path of the key
    type: str  # field type: str, int, float, bool, ip, time
    value: Any  # None renders as null; lists and dicts are written as they are


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _scalar(name: str, kind: str, value: Any) -> Any:
    """`value` as the JSON type the field declares."""
    if value is None:
        return None
    try:
        if kind == "int":
            if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
                raise ValueError(value)
            return int(value)
        if kind == "float":
            return float(value)
        if kind == "bool":
            if isinstance(value, str):
                if value.lower() not in ("true", "false"):
                    raise ValueError(value)
                return value.lower() == "true"
            return bool(value)
    except (TypeError, ValueError):
        raise InputError(f"field '{name}': '{value}' is not a valid {kind}") from None
    return value if isinstance(value, str) else _text(value)


def _typed(name: str, kind: str, value: Any) -> Any:
    if isinstance(value, dict | list):
        return value  # built by `list` / `object` sources, already typed
    return _scalar(name, kind, value)


def build_object(items: Sequence[JsonItem]) -> dict[str, Any]:
    """The nested object for `items`; a key used both as a value and as a parent is an error."""
    root: dict[str, Any] = {}
    for item in items:
        parts = item.name.split(".")
        node = root
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            if not isinstance(child, dict):
                raise InputError(f"field '{item.name}': '{part}' is also a plain value")
            node = child
        last = parts[-1]
        if last in node:
            raise InputError(f"field '{item.name}' clashes with another field of the same path")
        node[last] = _typed(item.name, item.type, item.value)
    return root


def format_json(body: JsonBody, items: Sequence[JsonItem]) -> str:
    separators = (",", ":") if body.compact else (", ", ": ")
    try:
        return json.dumps(
            build_object(items),
            ensure_ascii=body.ensure_ascii,
            separators=separators,
            allow_nan=False,
        )
    except ValueError as exc:
        raise InputError(f"cannot write JSON: {exc}") from exc
