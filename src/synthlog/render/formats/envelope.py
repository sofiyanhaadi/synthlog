"""Syslog envelope in front of the body. Supported: none, pri, rfc3164 and rfc5424."""

from __future__ import annotations

from datetime import datetime

from synthlog.errors import InputError
from synthlog.profiles.schema import Envelope

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def rfc5424_timestamp(when: datetime) -> str:
    """ISO 8601 with whole seconds; `Z` for UTC, else `+HH:MM`."""
    text = when.isoformat(timespec="seconds")
    return text[:-6] + "Z" if text.endswith("+00:00") else text


def _token(value: str) -> str:
    """A header field: RFC 5424 forbids spaces in it, and an empty one is written `-`."""
    return "".join(value.split()) or "-"


def rfc3164_timestamp(when: datetime) -> str:
    """`Mmm dd HH:MM:SS` with the day padded by a space, as RFC 3164 says (`Dec  4`)."""
    return f"{_MONTHS[when.month - 1]} {when.day:2d} {when:%H:%M:%S}"


def wrap(
    envelope: Envelope,
    severity: int,
    body: str,
    *,
    when: datetime | None = None,
    hostname: str = "",
    app_name: str = "",
    procid: str = "",
    msgid: str = "",
) -> str:
    """Put the header in front of `body`.

    `when` must already be in the zone the header uses; `hostname` is the sending host.
    `when` and `hostname` are read by rfc3164 and rfc5424; `app_name`, `procid` and `msgid`
    only by rfc5424 (an empty one becomes `-`). The rfc5424 body follows the header after one
    space, where the structured-data element would be (Check Point puts its `[key:"v"; ...]`
    list there).
    """
    if envelope.type == "pri":
        return f"<{envelope.facility * 8 + severity}>{body}"
    if envelope.type == "rfc3164":
        if when is None:
            raise InputError("rfc3164 envelope needs an event time")
        pri = envelope.facility * 8 + severity
        return f"<{pri}>{rfc3164_timestamp(when)} {hostname} {body}"
    if envelope.type == "rfc5424":
        if when is None:
            raise InputError("rfc5424 envelope needs an event time")
        pri = envelope.facility * 8 + severity
        head = " ".join(_token(x) for x in (hostname, app_name, procid, msgid))
        return f"<{pri}>1 {rfc5424_timestamp(when)} {head} {body}"
    return body
