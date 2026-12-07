"""Detect and strip a syslog envelope. One detector function per envelope type."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import NamedTuple

_PRI = re.compile(r"^<\d{1,3}>")
# `<PRI>` is optional: devices that forward without it still carry the RFC 3164 header.
_RFC3164 = re.compile(
    r"^(?:<\d{1,3}>)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ 0-3]?\d "
    r"\d{2}:\d{2}:\d{2} \S+ "
)
# RFC 5424 header: PRI, version 1, timestamp, hostname, app-name, procid, msgid, one space.
# The timestamp is `-` or ISO 8601 (the offset may be written loosely, as some devices do).
_RFC5424 = re.compile(r"^<\d{1,3}>1 (\S+) (\S+) (\S+) (\S+) (\S+) ")


class Split(NamedTuple):
    type: str  # "none", "pri", "rfc3164", "rfc5424"
    body: str


def _pri(line: str) -> str | None:
    match = _PRI.match(line)
    return line[match.end() :] if match else None


def _rfc3164(line: str) -> str | None:
    match = _RFC3164.match(line)
    return line[match.end() :] if match else None


def _rfc5424(line: str) -> str | None:
    match = _RFC5424.match(line)
    return line[match.end() :] if match else None


def rfc5424_header(line: str) -> dict[str, str] | None:
    """The header fields (timestamp, hostname, app_name, procid, msgid), or None."""
    match = _RFC5424.match(line)
    if match is None:
        return None
    keys = ("timestamp", "hostname", "app_name", "procid", "msgid")
    return dict(zip(keys, match.groups(), strict=True))


# Most specific first: rfc5424 and rfc3164 also start with <PRI>, so they must be listed
# before `pri` (one detector function each).
_DETECTORS: tuple[tuple[str, Callable[[str], str | None]], ...] = (
    ("rfc5424", _rfc5424),
    ("rfc3164", _rfc3164),
    ("pri", _pri),
)


def split(line: str) -> Split:
    """The envelope type found at the start of `line` and the rest of the line."""
    for name, detect in _DETECTORS:
        body = detect(line)
        if body is not None:
            return Split(name, body)
    return Split("none", line)


def strip_pri(line: str) -> str:
    """`line` without a leading `<PRI>`; a syslog receiver removes it before the SIEM sees it."""
    match = _PRI.match(line)
    return line[match.end() :] if match else line
