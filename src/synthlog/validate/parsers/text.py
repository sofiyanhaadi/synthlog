"""Read a free-text line back into fields, with the templates that write it.

Each template becomes one regular expression. They are tried from the most to the least fixed
text, so that a template never takes the lines of a more specific one, and the first that fits
the whole line wins. See `TextBody` for what a field matches.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from synthlog.profiles.schema import TextBody
from synthlog.validate.parsers.kv import KvPair

_FORMS = {"int": r"-?\d+", "float": r"-?\d+(?:\.\d+)?", "ip": r"[0-9A-Fa-f:.]+"}
# strftime directive -> what it writes; a day may be padded with a space (`Aug  6`)
_DIRECTIVES = {
    "Y": r"\d{4}",
    "m": r"\d{2}",
    "b": r"[A-Z][a-z]{2}",
    "d": r"[ \d]\d",
    "H": r"\d{2}",
    "M": r"\d{2}",
    "S": r"\d{2}",
    "L": r"\d{3}",
    "f": r"\d+",
    "z": r"(?:Z|[+-]\d{2}:?\d{2})",
    "%": "%",
}


def _time_form(pattern: str) -> str:
    """A regular expression for the times a strftime pattern writes."""
    parts = re.split(r"%(.)", pattern)
    return "".join(
        _DIRECTIVES.get(part, ".+?") if i % 2 else re.escape(part) for i, part in enumerate(parts)
    )


class TextParseError(ValueError):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class _Matcher(NamedTuple):
    event_type: str
    names: list[str]  # field of each group, in line order
    regex: re.Pattern[str]


def _matcher(body: TextBody, event_type: str) -> tuple[int, _Matcher]:
    fixed = body._fixed.get(event_type, {})
    names: list[str] = []
    pattern: list[str] = []
    weight = 0  # characters of the line the template states
    for kind, text in body.parts(event_type):
        if kind == "text":
            pattern.append(re.escape(text))
            weight += len(text)
        elif text in names:  # the same field again has the same value
            pattern.append(f"(?P=g{names.index(text)})")
        else:
            form = _FORMS.get(body._types.get(text, "str"), ".*?")
            if text in body._times:
                form = _time_form(body._times[text])
            if text in fixed:
                form = re.escape(fixed[text])
                weight += len(fixed[text])
            pattern.append(f"(?P<g{len(names)}>{form})")
            names.append(text)
    return weight, _Matcher(event_type, names, re.compile("".join(pattern)))


def _matchers(body: TextBody) -> list[_Matcher]:
    if body._matchers is None:
        built = [_matcher(body, name) for name in body.templates]
        body._matchers = [m for _, m in sorted(built, key=lambda item: -item[0])]
    found: list[_Matcher] = body._matchers
    return found


def parse_text(
    text: str, body: TextBody, spans: list[tuple[int, int]] | None = None
) -> tuple[str, list[KvPair]]:
    """The event type whose template reads `text`, and its fields in line order.

    With a `spans` list, the (start, end) of every value in `text` is appended, one per pair.
    """
    for matcher in _matchers(body):
        match = matcher.regex.fullmatch(text)
        if match is None:
            continue
        if spans is not None:
            spans.extend(match.span(i + 1) for i in range(len(matcher.names)))
        return matcher.event_type, [
            KvPair(name, match[i + 1], False) for i, name in enumerate(matcher.names)
        ]
    raise TextParseError("no template of the profile fits the line")
