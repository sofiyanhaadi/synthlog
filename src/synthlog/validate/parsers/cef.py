"""Parse a CEF body back into its header fields and extension pairs.

The inverse of `render.formats.cef` (ArcSight "Implementing CEF", version 26).

The header is split at unescaped pipes (`\\|` is a pipe in a field, `\\\\` a backslash); the
extension is everything after the seventh pipe, where pipes are plain text. Extension pairs
are found by their unescaped `=`: the key is the run of non-space characters before it, and the
previous value runs up to the single space in front of that key (further spaces belong to the
previous value, as the standard says). Trailing spaces of the last value are not kept, again
as the standard says.
"""

from __future__ import annotations

import re

from synthlog.profiles.schema import CefBody
from synthlog.validate.parsers.kv import KvPair

_VERSION = re.compile(r"^CEF:(\d+)$")
_UNESCAPE_HEADER = re.compile(r"\\([\\|])")
_UNESCAPE_VALUE = re.compile(r"\\([\\=nr])")
_VALUE_CHARS = {"n": "\n", "r": "\r"}


class CefParseError(ValueError):
    def __init__(self, message: str, position: int) -> None:
        super().__init__(f"{message} at position {position}")
        self.message = message
        self.position = position


def unescape_value(text: str) -> str:
    return _UNESCAPE_VALUE.sub(lambda m: _VALUE_CHARS.get(m[1], m[1]), text)


def split_header(text: str, count: int) -> tuple[list[tuple[int, int]], int]:
    """Spans of the first `count` pipe-delimited fields and the index where the rest starts.

    Pipes preceded by an odd number of backslashes do not delimit.
    """
    spans: list[tuple[int, int]] = []
    start = i = 0
    while i < len(text) and len(spans) < count:
        char = text[i]
        if char == "\\":
            i += 2
            continue
        if char == "|":
            spans.append((start, i))
            start = i + 1
        i += 1
    if len(spans) < count:
        raise CefParseError(f"expected {count} '|' separated header fields", len(text))
    return spans, start


def parse_extension(text: str, base: int = 0) -> list[tuple[str, str, tuple[int, int]]]:
    """(key, value, raw value span) for each pair of an extension; spans offset by `base`."""
    equals: list[int] = []
    i = 0
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == "=":
            equals.append(i)
        i += 1
    if not equals:
        if text.strip():
            raise CefParseError("extension has no key=value pair", base)
        return []
    key_starts: list[int] = []
    previous = -1
    for at in equals:
        gap = text[previous + 1 : at]
        space = gap.rfind(" ")
        if previous >= 0 and space < 0:
            raise CefParseError("missing space before key", base + at)
        start = previous + 1 + space + 1
        if start >= at:
            raise CefParseError("empty key", base + at)
        if previous < 0 and text[:start].strip(" "):
            raise CefParseError("unexpected text before the first key", base)
        key_starts.append(start)
        previous = at
    out: list[tuple[str, str, tuple[int, int]]] = []
    for n, at in enumerate(equals):
        if n + 1 < len(equals):
            end = key_starts[n + 1] - 1
        else:
            end = max(len(text.rstrip(" ")), at + 1)
        key = text[key_starts[n] : at]
        out.append((key, unescape_value(text[at + 1 : end]), (base + at + 1, base + end)))
    return out


def parse_cef(text: str, body: CefBody, spans: list[tuple[int, int]] | None = None) -> list[KvPair]:
    """The header fields (named as `body.header` says) then the extension pairs.

    With a `spans` list, the (start, end) of every raw value in `text` is appended, one per pair.
    """
    names = body.header_fields
    found, rest = split_header(text, 7)
    version = _VERSION.match(text[found[0][0] : found[0][1]])
    if version is None:
        raise CefParseError("expected 'CEF:<version>' at the start", 0)
    pairs: list[KvPair] = []
    for name, (a, b) in zip(names, found[1:], strict=True):
        pairs.append(KvPair(name, _UNESCAPE_HEADER.sub(r"\1", text[a:b]), False))
        if spans is not None:
            spans.append((a, b))
    for key, value, span in parse_extension(text[rest:], rest):
        pairs.append(KvPair(key, value, False))
        if spans is not None:
            spans.append(span)
    return pairs
