"""LEEF body: IBM QRadar Log Event Extended Format, versions 1.0 and 2.0.

Specification: "IBM QRadar: Log Event Extended Format (LEEF)", chapter 1 "LEEF overview"
(LEEF event components, event attributes, delimiter character),
https://www.ibm.com/docs/SS42VS_DSM/com.ibm.dsm.doc/c_LEEF_Format_Guide_LEEFeventcomps.html and
https://www.ibm.com/docs/en/SS42VS_DSM/com.ibm.dsm.doc/b_Leef_format_guide.pdf

    LEEF:1.0|Vendor|Product|Version|EventID|<attributes>
    LEEF:2.0|Vendor|Product|Version|EventID|DelimiterCharacter|<attributes>

Attributes are `key=value` pairs separated by a tab (1.0, and the 2.0 default) or by the
delimiter named in the 2.0 header: one character, or a hex code written `x5E` / `0x5E` (1-4
hex digits). The EventID is at most 255 characters.

LEEF defines NO escaping. The guide only advises against a tab, pipe or caret in keys and
values. To keep every line parseable synthlog does this (and the unit tests pin it):

- a line break (LF, CR) anywhere is replaced with a space;
- the attribute delimiter inside a value is replaced with a space (`_` when the delimiter is
  itself a space);
- `|` inside a header field is replaced with `/`;
- `=` and `|` inside an attribute value are left as they are: the parser splits a pair at its
  first `=` and the header at its first 5 (1.0) or 6 (2.0) pipes, so neither is ambiguous.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from synthlog.errors import InputError
from synthlog.profiles.schema import LeefBody
from synthlog.render.formats.kv import to_text

MAX_EVENT_ID = 255
_HEADER = str.maketrans({"|": "/", "\n": " ", "\r": " "})
_BREAKS = str.maketrans({"\n": " ", "\r": " "})


def escape_header(text: str) -> str:
    return text.translate(_HEADER)


def value_cleaner(delimiter: str) -> Callable[[str], str]:
    """The function that makes a value safe for attributes separated by `delimiter`."""
    table = dict(_BREAKS)
    table[ord(delimiter)] = " " if delimiter != " " else "_"
    translate = str.maketrans(table)
    return lambda text: text.translate(translate)


def _event_id(text: str) -> str:
    text = escape_header(text)
    if len(text) > MAX_EVENT_ID:
        raise InputError(f"LEEF EventID is {len(text)} characters, the limit is {MAX_EVENT_ID}")
    return text


def _tail(body: LeefBody) -> str:
    return "|" + body.delimiter_text + "|" if body.version == "2.0" else "|"


def format_leef(
    body: LeefBody, header: Sequence[Any], attributes: Sequence[tuple[str, Any]]
) -> str:
    """One LEEF body. `header` holds vendor, product, version and event ID, in that order."""
    clean = value_cleaner(body.delimiter_char)
    vendor, product, version, event_id = (to_text(v) for v in header)
    head = "|".join(escape_header(x) for x in (vendor, product, version))
    pairs = body.delimiter_char.join(f"{k}={clean(to_text(v))}" for k, v in attributes)
    return f"LEEF:{body.version}|{head}|{_event_id(event_id)}{_tail(body)}{pairs}"


def compile_leef(body: LeefBody, names: Sequence[str]) -> Callable[[dict[str, Any], set[str]], str]:
    """`format_leef` for the output field `names` of one event type, resolved up front."""
    header_names = body.header_fields
    skip = set(header_names)
    keys = [n for n in names if n not in skip]
    clean = value_cleaner(body.delimiter_char)
    delimiter = body.delimiter_char
    tail = _tail(body)
    prefix = f"LEEF:{body.version}|"

    def line(values: dict[str, Any], omitted: set[str]) -> str:
        vendor, product, version, event_id = (to_text(values.get(n)) for n in header_names)
        head = "|".join(escape_header(x) for x in (vendor, product, version))
        pairs = delimiter.join(
            f"{k}={clean(to_text(values[k]))}" for k in keys if not omitted or k not in omitted
        )
        return f"{prefix}{head}|{_event_id(event_id)}{tail}{pairs}"

    return line
