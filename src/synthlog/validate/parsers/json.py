"""Parse a JSON body into ordered (path, text, is_string) triples: the inverse of the formatter.

Every leaf becomes one pair named by its path: `a.b` for object members, `a.b[]` for the
elements of an array (one pair per element, so repeated structure shows up repeatedly). An
empty array or object is a pair with the text `[]` or `{}`; `null`, `true` and `false` are
bare text. `quoted` is True exactly for JSON strings, which keeps `63` and `"63"` apart.
"""

from __future__ import annotations

import json
import re
from json.decoder import scanstring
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


_NUMBER_END = re.compile(r"[^,\]}\s]*")
_WHITESPACE = " \t\r\n"


def scan_json(text: str) -> dict[str, list[tuple[int, int]]]:
    """Where the leaves of one JSON object sit in `text`: path -> (start, end) of each value.

    Paths are those of `parse_json`; for a string the span is the text between the quotes.
    A path that repeats (array elements) lists its leaves in order. Raises JsonParseError when
    `text` is not an object.
    """
    spans: dict[str, list[tuple[int, int]]] = {}
    size = len(text)

    def skip(i: int) -> int:
        while i < size and text[i] in _WHITESPACE:
            i += 1
        return i

    def string(i: int) -> tuple[str, int]:
        try:
            return scanstring(text, i + 1)
        except (ValueError, IndexError) as exc:
            raise JsonParseError("invalid string", i) from exc

    def value(i: int, path: str) -> int:
        i = skip(i)
        if i >= size:
            raise JsonParseError("unexpected end", i)
        char = text[i]
        if char == "{":
            i = skip(i + 1)
            while i < size and text[i] != "}":
                if text[i] != '"':
                    raise JsonParseError("expected a key", i)
                key, i = string(i)
                i = skip(i)
                if i >= size or text[i] != ":":
                    raise JsonParseError("expected ':'", i)
                i = skip(value(i + 1, f"{path}.{key}" if path else key))
                if i < size and text[i] == ",":
                    i = skip(i + 1)
            return i + 1
        if char == "[":
            i = skip(i + 1)
            while i < size and text[i] != "]":
                i = skip(value(i, f"{path}[]"))
                if i < size and text[i] == ",":
                    i = skip(i + 1)
            return i + 1
        if char == '"':
            _, end = string(i)
            spans.setdefault(path, []).append((i + 1, end - 1))
            return end
        end = _NUMBER_END.match(text, i).end()  # type: ignore[union-attr]
        spans.setdefault(path, []).append((i, end))
        return end

    if skip(0) >= size or text[skip(0)] != "{":
        raise JsonParseError("expected a JSON object", 0)
    value(0, "")
    return spans
