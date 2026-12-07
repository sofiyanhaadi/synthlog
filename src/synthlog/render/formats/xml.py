"""XML body: a Windows event on one line, in the form `EvtRender` and Winlogbeat's
`event.original` give it.

    <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>...</System>
    <EventData><Data Name='X'>value</Data>...</EventData></Event>

The `System` section has a fixed element order (see `SYSTEM`); `Correlation` and `Security`
are always written, empty unless a field fills an attribute. Attribute values use the body's
quote character. Text escapes `&`, `<` and `>`; an attribute also escapes its own quote
character. Line breaks (and tabs in attributes) are written as character references, so one
event stays on one line and parses back to the same text. A character XML 1.0 forbids becomes
U+FFFD.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from synthlog.errors import InputError
from synthlog.profiles.schema import XmlBody
from synthlog.render.formats.kv import to_text

NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
SYSTEM_PREFIX = "System."

# element -> attributes it takes; None means the element holds text. Document order.
SYSTEM: dict[str, tuple[str, ...] | None] = {
    "Provider": ("Name", "Guid"),
    "EventID": None,
    "Version": None,
    "Level": None,
    "Task": None,
    "Opcode": None,
    "Keywords": None,
    "TimeCreated": ("SystemTime",),
    "EventRecordID": None,
    "Correlation": ("ActivityID", "RelatedActivityID"),
    "Execution": ("ProcessID", "ThreadID"),
    "Channel": None,
    "Computer": None,
    "Security": ("UserID",),
}
ALWAYS = frozenset({"Correlation", "Security"})  # written even with no attribute
REQUIRED = ("Provider", "EventID", "Channel", "Computer")


@dataclass(frozen=True)
class XmlItem:
    name: str  # `System.<Element>[.<Attribute>]`, or `<group>.<Name>` for an EventData item
    value: Any  # None leaves a System value out and writes an empty Data item


def is_system(name: str) -> bool:
    return name.startswith(SYSTEM_PREFIX)


def data_name(name: str) -> str:
    """The `Name` of an EventData item: the field name without its group (`e4624.Foo` -> `Foo`)."""
    return name.partition(".")[2] or name


def _valid(char: str) -> bool:
    code = ord(char)
    return (
        code in (0x9, 0xA, 0xD)
        or 0x20 <= code <= 0xD7FF
        or 0xE000 <= code <= 0xFFFD
        or code >= 0x10000
    )


def _clean(text: str) -> str:
    return text if text.isprintable() else "".join(c if _valid(c) else "�" for c in text)


def escape_text(text: str) -> str:
    """Element text: `&`, `<`, `>` and line breaks."""
    text = _clean(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("\r", "&#xD;").replace("\n", "&#xA;")


def escape_attr(text: str, quote: str = "'") -> str:
    """Attribute value: `&`, `<`, `>`, its own quote character and all white space but ` `."""
    text = _clean(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace(quote, "&apos;" if quote == "'" else "&quot;")
    return text.replace("\r", "&#xD;").replace("\n", "&#xA;").replace("\t", "&#x9;")


def system_parts(items: Sequence[XmlItem]) -> dict[str, dict[str, str]]:
    """Values of the `System` fields by element: `{"": text}` or `{attribute: value}`.

    Checks the names and that the required elements have a value; a None value is left out.
    """
    parts: dict[str, dict[str, str]] = {}  # element -> {"": text} or {attribute: value}
    for item in items:
        element, _, attr = item.name[len(SYSTEM_PREFIX) :].partition(".")
        if element not in SYSTEM:
            raise InputError(
                f"field '{item.name}': '{element}' is not a System element; known: "
                + ", ".join(SYSTEM)
            )
        allowed = SYSTEM[element]
        if allowed is None and attr:
            raise InputError(f"field '{item.name}': System.{element} holds text, not attributes")
        if allowed is not None and attr not in allowed:
            raise InputError(
                f"field '{item.name}': System.{element} takes the attributes " + ", ".join(allowed)
            )
        if item.value is not None:
            parts.setdefault(element, {})[attr] = to_text(item.value)
    for element in REQUIRED:
        if element not in parts:
            raise InputError(f"xml body needs a value for System.{element}")
    return parts


def _system(items: Sequence[XmlItem], q: str) -> str:
    parts = system_parts(items)
    out = []
    for element, allowed in SYSTEM.items():
        found = parts.get(element)
        if found is None and element not in ALWAYS:
            continue
        found = found or {}
        if allowed is None:
            text = found.get("", "")
            out.append(f"<{element}>{escape_text(text)}</{element}>" if text else f"<{element}/>")
            continue
        attrs = "".join(
            f" {name}={q}{escape_attr(found[name], q)}{q}" for name in allowed if name in found
        )
        out.append(f"<{element}{attrs}/>")
    return "<System>" + "".join(out) + "</System>"


def _data(body: XmlBody, item: XmlItem) -> str:
    q = body.attr_quote
    head = f"<Data Name={q}{escape_attr(data_name(item.name), q)}{q}"
    text = to_text(item.value)
    if text:
        return f"{head}>{escape_text(text)}</Data>"
    return f"{head}/>" if body.empty == "self_closing" else f"{head}></Data>"


def format_xml(body: XmlBody, items: Sequence[XmlItem]) -> str:
    """One `<Event>` for `items` (System fields and EventData fields in output order)."""
    q = body.attr_quote
    system = [i for i in items if is_system(i.name)]
    data = [i for i in items if not is_system(i.name)]
    event = f"<Event xmlns={q}{NAMESPACE}{q}>{_system(system, q)}"
    if data:
        event += "<EventData>" + "".join(_data(body, i) for i in data) + "</EventData>"
    return event + "</Event>"
