"""Free-text body: a message template per event type, filled in with field values.

There is no standard to follow: the template is the format. A value is written as it is, except
that a line break becomes a space, because a log line is one line.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from synthlog.profiles.schema import TextBody
from synthlog.render.formats.kv import to_text

_BREAKS = str.maketrans({"\n": " ", "\r": " "})


def compile_text(body: TextBody, event_type: str) -> Callable[[dict[str, Any], set[str]], str]:
    """The message of `event_type` as a function of the event's values by field name.

    A field without a value (an optional one left out) is written empty.
    """
    parts = body.parts(event_type) if event_type in body.templates else []

    def line(values: dict[str, Any], omitted: set[str]) -> str:
        return "".join(
            text if kind == "text" else to_text(values.get(text)).translate(_BREAKS)
            for kind, text in parts
        )

    return line
