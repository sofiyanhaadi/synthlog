"""Syslog envelope in front of the body. Supported: none and pri."""

from __future__ import annotations

from synthlog.errors import InputError
from synthlog.profiles.schema import Envelope


def check_supported(envelope: Envelope) -> None:
    if envelope.type in ("rfc3164", "rfc5424"):
        raise InputError(f"envelope type '{envelope.type}' is not supported yet")


def wrap(envelope: Envelope, severity: int, body: str) -> str:
    if envelope.type == "pri":
        return f"<{envelope.facility * 8 + severity}>{body}"
    return body
