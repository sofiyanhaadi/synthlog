"""CSV body: positional values, PAN-OS style quoting.

A value is wrapped in the quote character when it contains the separator, the quote
character, a line break, or starts or ends with a space. Inside quotes the quote character is
doubled (`escape_quote: double`) or, for `backslash`, a quote and a backslash are each
prefixed with a backslash. Empty values stay empty columns, so every line has the same
number of columns.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from synthlog.profiles.schema import CsvBody
from synthlog.render.formats.kv import to_text


@dataclass(frozen=True)
class CsvItem:
    quote: str  # per-field override: auto, always or never
    value: Any  # None renders as an empty column


def needs_quotes(text: str, body: CsvBody) -> bool:
    """True when `text` cannot be written bare under the minimal quoting rule."""
    if body.sep and body.sep in text:
        return True
    if body.quote_char and body.quote_char in text:
        return True
    if "\n" in text or "\r" in text:
        return True
    return text != text.strip(" ")


def escape_value(text: str, body: CsvBody) -> str:
    """Escape the content of a quoted value."""
    if body.escape_quote == "backslash":
        text = text.replace("\\", "\\\\")
        return text.replace(body.quote_char, "\\" + body.quote_char)
    return text.replace(body.quote_char, body.quote_char * 2)


def _quoted(item: CsvItem, text: str, body: CsvBody) -> bool:
    if item.quote == "always":
        return True
    if item.quote == "never":
        return False
    if body.quote_mode == "always":
        return True
    if body.quote_mode == "never":
        return False
    return needs_quotes(text, body)


def format_csv(body: CsvBody, items: Sequence[CsvItem]) -> str:
    cells = []
    for item in items:
        text = to_text(item.value)
        if _quoted(item, text, body):
            text = body.quote_char + escape_value(text, body) + body.quote_char
        cells.append(text)
    return body.sep.join(cells)
