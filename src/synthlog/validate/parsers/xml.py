"""Parse one Windows event (XML) into ordered (key, text) pairs: the inverse of the formatter.

Keys: `System.<Element>` for an element with text, `System.<Element>.<Attribute>` for an
attribute, and `System.<Element>` with the text `""` for an empty element without attributes
(`Correlation`, `Security`), so the element set and order show up in the pairs.
`EventData.<Name>` is one `<Data Name='...'>`; an empty one has the text `""`. Everything
is text, so every pair is `quoted`.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from synthlog.validate.parsers.kv import KvPair

SYSTEM = "System"
EVENT_DATA = "EventData"


class XmlParseError(ValueError):
    def __init__(self, message: str, position: int = 0) -> None:
        super().__init__(f"{message} at position {position}")
        self.message = message
        self.position = position


def _local(tag: str) -> str:
    return tag.rpartition("}")[2]


def _system(system: ET.Element, out: list[KvPair]) -> None:
    for child in system:
        key = f"{SYSTEM}.{_local(child.tag)}"
        text = (child.text or "").strip()
        if child.attrib:
            out.extend(KvPair(f"{key}.{name}", value, True) for name, value in child.attrib.items())
        if text or not child.attrib:
            out.append(KvPair(key, text, True))


def pairs_of(event: ET.Element) -> list[KvPair]:
    """Pairs of a parsed `<Event>` element."""
    if _local(event.tag) != "Event":
        raise XmlParseError(f"root element is '{_local(event.tag)}', expected Event", 0)
    out: list[KvPair] = []
    for section in event:
        name = _local(section.tag)
        if name == SYSTEM:
            _system(section, out)
        elif name == EVENT_DATA:
            for item in section:
                label = item.attrib.get("Name", "")
                out.append(KvPair(f"{EVENT_DATA}.{label}", item.text or "", True))
        else:
            raise XmlParseError(f"unexpected element '{name}' in Event", 0)
    return out


def parse_xml(text: str) -> list[KvPair]:
    """Pairs of one event; raises XmlParseError when `text` is not well-formed Event XML."""
    try:
        root = ET.fromstring(text.strip())
    except ET.ParseError as exc:
        line, column = exc.position
        raise XmlParseError(str(exc).split(":")[0], column) from exc
    return pairs_of(root)


def pair_key(field_name: str) -> str:
    """The pair key a profile field produces: `System.*` as is, else `EventData.<Name>`."""
    if field_name.startswith(f"{SYSTEM}."):
        return field_name
    return f"{EVENT_DATA}.{field_name.partition('.')[2] or field_name}"
