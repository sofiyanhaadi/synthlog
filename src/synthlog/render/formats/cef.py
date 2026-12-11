"""CEF body: ArcSight Common Event Format.

Specification: "Implementing ArcSight Common Event Format (CEF)", version 26 (OpenText, formerly
Micro Focus), https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-24.1/pdfdoc/cef-implementation-standard/cef-implementation-standard.pdf
(sections "Header Information", "The Extension Field", "Character Encoding"). This module was
written from copies of that document published elsewhere; the publisher's PDF refuses automated
downloads and was not compared with them.

    CEF:Version|Vendor|Product|Version|Device Event Class ID|Name|Severity|Extension

- Header fields: a backslash and a pipe inside a field are escaped with a backslash (`\\`, `\\|`).
  The standard allows line breaks only in extension values, so a CR or LF in a header field is
  replaced with a space.
- Extension: `key=value` pairs separated by one space. In a value a backslash is `\\\\`, an
  equals sign is `\\=`, and a line break is `\\n` (LF) or `\\r` (CR). A pipe is not escaped in the
  extension. A value may hold spaces: it runs until the next ` key=` token, so the key of a pair
  has no space and no `=`.
- Severity is an integer 0-10 or one of Unknown, Low, Medium, High, Very-High; anything else is
  an InputError.
- Not implemented: the extra escaping of `=`, `%` and `#` that version 26 asks for in a
  vulnerability string mapped to Device Event Class ID.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from synthlog.errors import InputError
from synthlog.profiles.schema import CEF_SEVERITY_WORDS, CefBody, cef_severity_ok
from synthlog.render.formats.kv import to_text

_HEADER = str.maketrans({"\\": "\\\\", "|": "\\|", "\n": " ", "\r": " "})
_EXTENSION = str.maketrans({"\\": "\\\\", "=": "\\=", "\n": "\\n", "\r": "\\r"})


def escape_header(text: str) -> str:
    return text.translate(_HEADER)


def escape_extension(text: str) -> str:
    return text.translate(_EXTENSION)


def severity_text(value: Any) -> str:
    text = to_text(value)
    if not cef_severity_ok(text):
        raise InputError(
            f"CEF severity resolved to '{text}', expected 0-10 or one of "
            + ", ".join(CEF_SEVERITY_WORDS)
        )
    return text


def format_cef(body: CefBody, header: Sequence[Any], extension: Sequence[tuple[str, Any]]) -> str:
    """One CEF body. `header` holds the six header values in order, `extension` (key, value)."""
    *first, severity = header
    parts = [f"CEF:{body.version}", *(escape_header(to_text(v)) for v in first)]
    parts.append(severity_text(severity))
    pairs = " ".join(f"{k}={escape_extension(to_text(v))}" for k, v in extension)
    return "|".join(parts) + "|" + pairs


def compile_cef(body: CefBody, names: Sequence[str]) -> Callable[[dict[str, Any], set[str]], str]:
    """`format_cef` for the output field `names` of one event type, resolved up front.

    The returned function takes the event's values by field name and the names left out. A
    header field the event type does not fill is written empty.
    """
    header_names = body.header_fields
    skip = set(header_names)
    keys = [n for n in names if n not in skip]
    prefix = f"CEF:{body.version}|"

    def line(values: dict[str, Any], omitted: set[str]) -> str:
        head = [escape_header(to_text(values.get(n))) for n in header_names[:-1]]
        head.append(severity_text(values.get(header_names[-1])))
        pairs = " ".join(
            f"{k}={escape_extension(to_text(values[k]))}"
            for k in keys
            if not omitted or k not in omitted
        )
        return prefix + "|".join(head) + "|" + pairs

    return line
