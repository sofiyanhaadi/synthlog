"""Parse a JSON body into ordered (path, text, is_string) triples: the inverse of the formatter.

Every leaf becomes one pair named by its path: `a.b` for object members, `a.b[]` for the
elements of an array (one pair per element, so repeated structure shows up repeatedly). An
empty array or object is a pair with the text `[]` or `{}`; `null`, `true` and `false` are
bare text. `quoted` is True exactly for JSON strings, which keeps `63` and `"63"` apart.
"""

from __future__ import annotations

import json
from typing import Any

from synthlog.validate.parsers.kv import KvPair


class JsonParseError(ValueError):
    def __init__(self, message: str, position: int = 0) -> None:
        super().__init__(f"{message} at position {position}")
        self.message = message
        self.position = position


def _walk(value: Any, path: str, out: list[KvPair]) -> None:
    if isinstance(value, dict):
        if not value:
            out.append(KvPair(path, "{}", False))
        for key, child in value.items():
            _walk(child, f"{path}.{key}" if path else key, out)
    elif isinstance(value, list):
        if not value:
            out.append(KvPair(path, "[]", False))
        for child in value:
            _walk(child, f"{path}[]", out)
    elif isinstance(value, str):
        out.append(KvPair(path, value, True))
    elif value is None:
        out.append(KvPair(path, "null", False))
    elif isinstance(value, bool):
        out.append(KvPair(path, "true" if value else "false", False))
    else:
        out.append(KvPair(path, str(value), False))


def parse_json(text: str) -> list[KvPair]:
    """Leaf pairs of one JSON object; raises JsonParseError when `text` is not an object."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise JsonParseError(exc.msg, exc.pos) from exc
    if not isinstance(data, dict):
        raise JsonParseError("expected a JSON object", 0)
    pairs: list[KvPair] = []
    _walk(data, "", pairs)
    return pairs
