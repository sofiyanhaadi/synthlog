"""Detect and strip a syslog envelope. One detector function per envelope type."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import NamedTuple

_PRI = re.compile(r"^<\d{1,3}>")


class Split(NamedTuple):
    type: str  # "none", "pri", ...
    body: str


def _pri(line: str) -> str | None:
    match = _PRI.match(line)
    return line[match.end() :] if match else None


# Most specific first: rfc5424 and rfc3164 also start with <PRI>, so they must be listed
# before `pri` when they are added (one detector function each).
_DETECTORS: tuple[tuple[str, Callable[[str], str | None]], ...] = (("pri", _pri),)


def split(line: str) -> Split:
    """The envelope type found at the start of `line` and the rest of the line."""
    for name, detect in _DETECTORS:
        body = detect(line)
        if body is not None:
            return Split(name, body)
    return Split("none", line)
