"""Parse a CSV body back into cells; the inverse of `render.formats.csv`."""

from __future__ import annotations

from typing import NamedTuple

from synthlog.profiles.schema import CsvBody


class CsvCell(NamedTuple):
    value: str  # unquoted and unescaped
    quoted: bool


class CsvParseError(ValueError):
    def __init__(self, message: str, position: int) -> None:
        super().__init__(f"{message} at position {position}")
        self.message = message
        self.position = position


def _quoted_cell(text: str, start: int, body: CsvBody) -> tuple[str, int]:
    """Read a quoted cell whose opening quote is at `start`; returns (value, next index)."""
    quote = body.quote_char
    i = start + len(quote)
    out: list[str] = []
    while i < len(text):
        if body.escape_quote == "backslash" and text[i] == "\\" and i + 1 < len(text):
            if text.startswith(quote, i + 1):
                out.append(quote)
                i += 1 + len(quote)
                continue
            if text[i + 1] == "\\":
                out.append("\\")
                i += 2
                continue
        if body.escape_quote == "double" and text.startswith(quote * 2, i):
            out.append(quote)
            i += 2 * len(quote)
        elif text.startswith(quote, i):
            return "".join(out), i + len(quote)
        else:
            out.append(text[i])
            i += 1
    raise CsvParseError("unterminated quoted value", start)


def parse_csv(
    text: str, body: CsvBody, spans: list[tuple[int, int]] | None = None
) -> list[CsvCell]:
    """Split `text` (envelope already removed) into cells, honouring quotes and escapes.

    With a `spans` list, the (start, end) of every cell in `text` is appended to it, one per
    cell and without the quotes: what a caller needs to replace a value in place.
    """
    sep, quote = body.sep, body.quote_char
    if not sep:
        raise CsvParseError("sep must not be empty", 0)
    cells: list[CsvCell] = []
    i = 0
    while True:
        if body.quote_mode != "never" and quote and text.startswith(quote, i):
            opened = i
            value, i = _quoted_cell(text, i, body)
            if spans is not None:
                spans.append((opened + len(quote), i - len(quote)))
            if i < len(text) and not text.startswith(sep, i):
                raise CsvParseError("expected separator after closing quote", i)
            cells.append(CsvCell(value, True))
        else:
            end = text.find(sep, i)
            end = len(text) if end < 0 else end
            if spans is not None:
                spans.append((i, end))
            cells.append(CsvCell(text[i:end], False))
            i = end
        if i >= len(text):
            return cells
        i += len(sep)  # a separator at the very end means one more, empty, cell
        if i >= len(text):
            if spans is not None:
                spans.append((len(text), len(text)))
            cells.append(CsvCell("", False))
            return cells
