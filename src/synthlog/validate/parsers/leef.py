"""Parse a LEEF body back into its header fields and attribute pairs.

The inverse of `render.formats.leef` (IBM QRadar LEEF 1.0 and 2.0). The header is the first
5 (1.0) or 6 (2.0) pipe-separated parts; a 2.0 header without a delimiter (empty sixth part)
means a tab. Attributes are split at the delimiter and each at its first `=`. LEEF defines
no escaping, so values are taken as they are.
"""

from __future__ import annotations

import re

from synthlog.profiles.schema import LeefBody, leef_delimiter
from synthlog.validate.parsers.kv import KvPair

_VERSION = re.compile(r"^LEEF:([12]\.0)$")


class LeefParseError(ValueError):
    def __init__(self, message: str, position: int) -> None:
        super().__init__(f"{message} at position {position}")
        self.message = message
        self.position = position


def parse_leef(
    text: str, body: LeefBody, spans: list[tuple[int, int]] | None = None
) -> list[KvPair]:
    """The header fields (named as `body.header` says) then the attributes, in order.

    With a `spans` list, the (start, end) of every value in `text` is appended, one per pair.
    The version and delimiter come from the line itself, not from `body`.
    """
    names = body.header_fields
    first = text.find("|")
    version = _VERSION.match(text[:first]) if first >= 0 else None
    if version is None:
        raise LeefParseError("expected 'LEEF:1.0|' or 'LEEF:2.0|' at the start", 0)
    cuts: list[int] = []  # positions of the pipes after the version
    at = first
    while len(cuts) < 4:  # vendor, product, version and event ID each end at a pipe
        at = text.find("|", at + 1)
        if at < 0:
            raise LeefParseError("expected 5 '|' separated header parts", len(text))
        cuts.append(at)
    bounds = [first, *cuts]
    parts = [(bounds[i] + 1, bounds[i + 1]) for i in range(len(bounds) - 1)]
    delimiter = "\t"
    if version[1] == "2.0":
        # the sixth part is the delimiter and ends at the next pipe, after the 5 other parts
        end = text.find("|", bounds[-1] + 1)
        if end < 0:
            raise LeefParseError("expected 6 '|' separated header parts", len(text))
        code = text[bounds[-1] + 1 : end]
        if code:
            try:
                delimiter = leef_delimiter(code)
            except ValueError as exc:
                raise LeefParseError(f"bad delimiter {exc}", bounds[-1] + 1) from None
        rest = end + 1
    else:
        rest = bounds[-1] + 1
    pairs: list[KvPair] = []
    for name, (a, b) in zip(names, parts, strict=True):
        pairs.append(KvPair(name, text[a:b], False))
        if spans is not None:
            spans.append((a, b))
    position = rest
    for chunk in text[rest:].split(delimiter):
        start = position
        position += len(chunk) + len(delimiter)
        if not chunk:
            continue
        equals = chunk.find("=")
        if equals <= 0:
            raise LeefParseError("expected 'key=value'", start)
        pairs.append(KvPair(chunk[:equals], chunk[equals + 1 :], False))
        if spans is not None:
            spans.append((start + equals + 1, start + len(chunk)))
    return pairs
