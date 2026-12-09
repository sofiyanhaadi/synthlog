"""Parse a KV body back into ordered (key, raw_value, quoted) triples."""

from __future__ import annotations

from typing import NamedTuple

from synthlog.profiles.schema import KvBody


class KvPair(NamedTuple):
    key: str
    value: str  # unquoted and unescaped
    quoted: bool


class KvParseError(ValueError):
    def __init__(self, message: str, position: int) -> None:
        super().__init__(f"{message} at position {position}")
        self.message = message
        self.position = position


def _unescapes(body: KvBody) -> list[tuple[str, str]]:
    """(escaped form, original) pairs, longest escaped form first."""
    pairs = [(esc, orig) for orig, esc in body.escape.items() if esc]
    return sorted(pairs, key=lambda p: len(p[0]), reverse=True)


def _quoted_value(
    text: str, start: int, body: KvBody, table: list[tuple[str, str]]
) -> tuple[str, int]:
    """Read a quoted value whose opening quote is at `start`; returns (value, next index)."""
    quote = body.quote_char
    i = start + len(quote)
    out: list[str] = []
    while i < len(text):
        for escaped, original in table:
            if text.startswith(escaped, i):
                out.append(original)
                i += len(escaped)
                break
        else:
            if text.startswith(quote, i):
                return "".join(out), i + len(quote)
            out.append(text[i])
            i += 1
    raise KvParseError("unterminated quoted value", start)


def parse_kv(text: str, body: KvBody, spans: list[tuple[int, int]] | None = None) -> list[KvPair]:
    """Split `text` (envelope already removed) into pairs, honouring quotes and escapes.

    With a `spans` list, the (start, end) of every value in `text` is appended to it, one per
    pair and without the quotes: what a caller needs to replace a value in place.
    """
    shift = 0
    if body.suffix:  # real devices leave trailing blanks after a closing bracket
        text = text.rstrip()
    if body.prefix and text.startswith(body.prefix):
        text = text[len(body.prefix) :]
        shift = len(body.prefix)
    if body.suffix and text.endswith(body.suffix):
        text = text[: -len(body.suffix)]
    sep, assign, quote = body.pair_sep, body.assign, body.quote_char
    if not sep or not assign:
        raise KvParseError("pair_sep and assign must not be empty", 0)
    table = _unescapes(body)
    pairs: list[KvPair] = []
    i = 0
    while True:
        while text.startswith(sep, i):
            i += len(sep)
        if i >= len(text):
            return pairs
        key_end = text.find(assign, i)
        sep_at = text.find(sep, i)
        if key_end < 0 or (0 <= sep_at < key_end):
            raise KvParseError(f"expected '{assign}' after key", i)
        key = text[i:key_end]
        if not key or (quote and quote in key):
            raise KvParseError("invalid key", i)
        i = key_end + len(assign)
        if quote and text.startswith(quote, i):
            opened = i
            value, i = _quoted_value(text, i, body, table)
            if spans is not None:
                spans.append((shift + opened + len(quote), shift + i - len(quote)))
            # a separator with nothing after it (`"a";]`) also ends the list
            if body.suffix and sep.rstrip() and text[i:] == sep.rstrip():
                i = len(text)
            if i < len(text) and not text.startswith(sep, i):
                raise KvParseError("expected separator after closing quote", i)
            pairs.append(KvPair(key, value, True))
        else:
            end = text.find(sep, i)
            end = len(text) if end < 0 else end
            if spans is not None:
                spans.append((shift + i, shift + end))
            pairs.append(KvPair(key, text[i:end], False))
            i = end
