"""Wazuh EventChannel body: a Windows event as the JSON line the Wazuh agent sends.

    {"win":{"system":{"providerName":...,"eventID":"4624",...,"message":"\\"...\\""},
            "eventdata":{"subjectUserSid":...}}}

The profile fields are the same as for the XML body (`System.<Element>[.<Attribute>]` and the
EventData items `<group>.<Name>`); this formatter only renames them:

- `System` fields become camelCase keys (`System.Provider.Name` -> `providerName`,
  `System.TimeCreated.SystemTime` -> `systemTime`, `System.Execution.ProcessID` ->
  `processID`). The order is the one the agent writes. Every value is a string. `Correlation`
  and `Security` have no key (the agent does not write them).
- An EventData item `Name` becomes the key with its first letter lowercased (`SubjectUserSid`
  -> `subjectUserSid`). An item with an empty value is left out.
- `severityValue` is `AUDIT_FAILURE` or `AUDIT_SUCCESS` from the keywords, else the level name.
- `message` is the event's message template (see `data/windows_messages.json`) with `%n` replaced
  by the nth EventData value, `%%nnnn` parameter references replaced by their text, lines
  separated by CRLF, and the whole text inside double quotes, as the agent writes it. A provider
  or event without a template gets no `message` key.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from functools import cache
from pathlib import Path
from typing import Any

from synthlog.errors import InputError
from synthlog.profiles.schema import JsonBody
from synthlog.render.formats.kv import to_text
from synthlog.render.formats.xml import SYSTEM_PREFIX, XmlItem, data_name, is_system, system_parts

MESSAGES_FILE = Path(__file__).resolve().parents[2] / "data" / "windows_messages.json"

# (element, attribute or "") -> key; document order of the agent's output
SYSTEM_KEYS: dict[tuple[str, str], str] = {
    ("Provider", "Name"): "providerName",
    ("Provider", "Guid"): "providerGuid",
    ("EventID", ""): "eventID",
    ("Version", ""): "version",
    ("Level", ""): "level",
    ("Task", ""): "task",
    ("Opcode", ""): "opcode",
    ("Keywords", ""): "keywords",
    ("TimeCreated", "SystemTime"): "systemTime",
    ("EventRecordID", ""): "eventRecordID",
    ("Execution", "ProcessID"): "processID",
    ("Execution", "ThreadID"): "threadID",
    ("Channel", ""): "channel",
    ("Computer", ""): "computer",
}
AUDIT_FAILURE = 0x0010000000000000
AUDIT_SUCCESS = 0x0020000000000000
LEVELS = {1: "CRITICAL", 2: "ERROR", 3: "WARNING", 4: "INFORMATION", 5: "VERBOSE"}
_INSERT = re.compile(r"%(\d+)")
_PARAMETER = re.compile(r"%%(\d+)")


@cache
def _messages() -> dict[str, Any]:
    try:
        return json.loads(MESSAGES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise InputError(f"cannot read message templates {MESSAGES_FILE}: {exc}") from exc


def severity_value(keywords: str | None, level: str | None) -> str:
    """`win.system.severityValue` as Wazuh's winevtchannel decoder derives it.

    Levels 1-5 give their name. Level 0 gives AUDIT_FAILURE or AUDIT_SUCCESS from the keyword
    bits, else UNKNOWN; any other level is UNKNOWN. (A missing level counts as 4, as before.)
    """
    try:
        bits = int(keywords or "0", 16)
    except ValueError:
        bits = 0
    match = re.match(r"\s*[+-]?\d+", level) if level is not None else None
    number = int(match[0]) if match else (4 if level is None else 0)  # strtol: no digits is 0
    if number == 0:
        if bits & AUDIT_FAILURE:
            return "AUDIT_FAILURE"
        if bits & AUDIT_SUCCESS:
            return "AUDIT_SUCCESS"
    return LEVELS.get(number, "UNKNOWN")


def lower_first(name: str) -> str:
    """`SubjectUserSid` -> `subjectUserSid`."""
    return name[:1].lower() + name[1:]


def message_text(provider: str, event_id: str, version: str, values: Sequence[str]) -> str | None:
    """The event message, or None when no template is stored for this provider/event/version.

    `values` are all EventData values in order (empty ones included): `%n` is `values[n - 1]`.
    """
    entry = _messages().get(provider)
    template = ((entry or {}).get("messages", {}).get(event_id) or {}).get(version)
    if template is None:
        return None
    parameters: dict[str, str] = (entry or {}).get("parameters", {})

    def resolve(text: str) -> str:
        return _PARAMETER.sub(lambda m: parameters.get(m[1], m[0]), text)

    def insert(match: re.Match[str]) -> str:
        n = int(match[1])
        return resolve(values[n - 1]) if 1 <= n <= len(values) else ""

    text = _INSERT.sub(insert, template)
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


def build_event(items: Sequence[XmlItem]) -> dict[str, Any]:
    """The `{"win": {...}}` object for the System and EventData fields in `items`."""
    system_items = [i for i in items if is_system(i.name)]
    data_items = [i for i in items if not is_system(i.name)]
    parts = system_parts(system_items)
    system: dict[str, str] = {}
    for (element, attr), key in SYSTEM_KEYS.items():
        value = parts.get(element, {}).get(attr)
        if value is not None:
            system[key] = value
    system["severityValue"] = severity_value(system.get("keywords"), system.get("level"))
    values = [to_text(i.value) for i in data_items]
    message = message_text(
        system.get("providerName", ""),
        system.get("eventID", ""),
        system.get("version", "0"),
        values,
    )
    if message is not None:
        system["message"] = f'"{message}"'
    eventdata: dict[str, str] = {}
    for item, text in zip(data_items, values, strict=True):
        if text:
            eventdata[lower_first(data_name(item.name))] = text
    win: dict[str, Any] = {"system": system}
    if eventdata:
        win["eventdata"] = eventdata
    return {"win": win}


def format_wazuh_eventchannel(body: JsonBody, items: Sequence[XmlItem]) -> str:
    """One JSON line for the event; raises InputError for a field that is no System element."""
    separators = (",", ":") if body.compact else (", ", ": ")
    try:
        return json.dumps(
            build_event(items),
            ensure_ascii=body.ensure_ascii,
            separators=separators,
            allow_nan=False,
        )
    except ValueError as exc:
        raise InputError(f"cannot write JSON: {exc}") from exc


def key_of(field_name: str) -> str:
    """The dotted JSON path a profile field ends up at (`win.system.eventID`, ...)."""
    if field_name.startswith(SYSTEM_PREFIX):
        element, _, attr = field_name[len(SYSTEM_PREFIX) :].partition(".")
        key = SYSTEM_KEYS.get((element, attr))
        return f"win.system.{key}" if key else ""
    return f"win.eventdata.{lower_first(data_name(field_name))}"
