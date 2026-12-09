"""Key-value body: `name=value` pairs with configurable quoting."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from synthlog.profiles.schema import KvBody


@dataclass(frozen=True)
class KvItem:
    name: str
    type: str  # field type: str, int, float, bool, ip, time
    quote: str  # per-field override: auto, always or never
    value: Any  # None renders as an empty string


def to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


@lru_cache(maxsize=64)
def _escaper(items: tuple[tuple[str, str], ...]) -> re.Pattern[str] | None:
    keys = sorted((k for k, _ in items if k), key=len, reverse=True)
    return re.compile("|".join(map(re.escape, keys))) if keys else None


def _escape(text: str, table: dict[str, str]) -> str:
    """Replace every key of `table` in one pass, so replacements are never re-escaped.

    At each position the longest matching key wins (the alternation is ordered by length).
    """
    pattern = _escaper(tuple(table.items())) if table else None
    if pattern is None:
        return text
    return pattern.sub(lambda m: table[m.group(0)], text)


_SPACE_RE = re.compile(r"\s")


def _needs_quotes(text: str, specials: tuple[str, ...]) -> bool:
    if text == "" or _SPACE_RE.search(text):
        return True
    return any(s in text for s in specials)


def _quoted(item: KvItem, text: str, body: KvBody, specials: tuple[str, ...]) -> bool:
    if item.quote == "always":
        return True
    if item.quote == "never":
        return False
    if body.quote_mode == "always":
        return True
    if body.quote_mode == "never":
        return False
    if body.quote_mode == "strings":
        return item.type == "str"
    return _needs_quotes(text, specials)


def format_kv(body: KvBody, items: Sequence[KvItem]) -> str:
    specials = tuple(s for s in (body.pair_sep, body.assign, body.quote_char) if s)
    pairs = []
    for item in items:
        text = to_text(item.value)
        if _quoted(item, text, body, specials):
            text = body.quote_char + _escape(text, body.escape) + body.quote_char
        pairs.append(f"{item.name}{body.assign}{text}")
    return body.prefix + body.pair_sep.join(pairs) + body.suffix


def compile_escape(table: dict[str, str]) -> Callable[[str], str] | None:
    """`_escape` for a fixed table, resolved once; None when there is nothing to escape."""
    keys = sorted((k for k in table if k), key=len, reverse=True)
    if not keys:
        return None
    pattern = re.compile("|".join(map(re.escape, keys)))
    search = pattern.search
    if all(len(k) == 1 for k in keys):
        translate = str.maketrans({k: table[k] for k in keys})
        return lambda text: text.translate(translate) if search(text) else text
    return lambda text: pattern.sub(lambda m: table[m.group(0)], text) if search(text) else text


def compile_kv(
    body: KvBody, fields: Sequence[tuple[str, str, str]]
) -> Callable[[dict[str, Any], set[str]], str]:
    """`format_kv` for fixed fields `(name, type, quote)`, with the quoting decided up front.

    The returned function takes the event's values by field name and the names left out.
    """
    specials = [s for s in (body.pair_sep, body.assign, body.quote_char) if s]
    quote_pattern = re.compile("|".join([r"\s", *map(re.escape, specials)]))
    needs_quotes = quote_pattern.search
    escape = compile_escape(body.escape)
    steps = []
    for name, field_type, quote in fields:
        if quote in ("always", "never"):
            mode = quote
        elif body.quote_mode in ("always", "never"):
            mode = body.quote_mode
        elif body.quote_mode == "strings":
            mode = "always" if field_type == "str" else "never"
        else:
            mode = "auto"
        steps.append((name, name + body.assign, mode))
    quote_char, pair_sep = body.quote_char, body.pair_sep
    prefix, suffix = body.prefix, body.suffix

    def line(values: dict[str, Any], omitted: set[str]) -> str:
        pairs = []
        for name, head, mode in steps:
            if omitted and name in omitted:
                continue
            value = values[name]
            text = value if type(value) is str else to_text(value)
            if mode == "always" or (mode == "auto" and (text == "" or needs_quotes(text))):
                if escape is not None:
                    text = escape(text)
                text = quote_char + text + quote_char
            pairs.append(head + text)
        return prefix + pair_sep.join(pairs) + suffix

    return line
