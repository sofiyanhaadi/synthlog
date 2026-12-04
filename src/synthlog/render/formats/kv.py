"""Key-value body: `name=value` pairs with configurable quoting."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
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


def _escape(text: str, table: dict[str, str]) -> str:
    """Replace every key of `table` in one pass, so replacements are never re-escaped."""
    if not table:
        return text
    keys = sorted(table, key=len, reverse=True)
    out: list[str] = []
    i = 0
    while i < len(text):
        for key in keys:
            if key and text.startswith(key, i):
                out.append(table[key])
                i += len(key)
                break
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _needs_quotes(text: str, body: KvBody) -> bool:
    if text == "" or any(c.isspace() for c in text):
        return True
    specials = [s for s in (body.pair_sep, body.assign, body.quote_char) if s]
    return any(s in text for s in specials)


def _quoted(item: KvItem, text: str, body: KvBody) -> bool:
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
    return _needs_quotes(text, body)


def format_kv(body: KvBody, items: Sequence[KvItem]) -> str:
    pairs = []
    for item in items:
        text = to_text(item.value)
        if _quoted(item, text, body):
            text = body.quote_char + _escape(text, body.escape) + body.quote_char
        pairs.append(f"{item.name}{body.assign}{text}")
    return body.prefix + body.pair_sep.join(pairs) + body.suffix
