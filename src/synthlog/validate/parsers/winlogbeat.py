"""Winlogbeat JSON documents (`{"events": [...]}`) as reference events for the xml body.

An event that carries the raw XML (`event.original`) is parsed from it: the System section and
the EventData order are then exact. An event without it (what the Elastic test files have) is
rebuilt structurally from `winlog.*`:

- the `System` elements are the fixed Windows set; `Provider` comes from `provider_name` and
  `provider_guid`, `EventID`, `Version`, `Channel`, `Computer` (`computer_name`), `EventRecordID`
  (`record_id`), `Execution` (`process.pid`, `process.thread.id`) and `TimeCreated`
  (`time_created`) from the fields of the same name;
- `Level` and `Opcode` are translated from their names (`information` is 4, `Info` is 0),
  `Keywords` from `Audit Success` / `Audit Failure` to their documented bit patterns;
- what Winlogbeat does not keep (`Task` as a number, the contents of `Correlation` and
  `Security`) is filled with a neutral value of the usual shape: `0`, empty, empty;
- `winlog.event_data` gives the EventData names; their order is the JSON object's, which
  Winlogbeat does not preserve, so such an event is marked `ordered=False`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from synthlog.validate.parsers.kv import KvPair
from synthlog.validate.parsers.xml import XmlParseError, parse_xml

_LEVELS = {"critical": "1", "error": "2", "warning": "3", "information": "4", "verbose": "5"}
_OPCODES = {"Info": "0", "Start": "1", "Stop": "2"}
_KEYWORDS = {"Audit Success": "0x8020000000000000", "Audit Failure": "0x8010000000000000"}


class WinlogbeatError(ValueError):
    pass


@dataclass(frozen=True)
class WinEvent:
    pairs: list[KvPair]
    raw: str  # the XML when there is one, else the event as compact JSON
    ordered: bool  # True when the EventData order is the real one (XML available)


def looks_like_document(text: str) -> bool:
    """True for a JSON object whose `events` is a list (a Winlogbeat test file)."""
    if not text.lstrip().startswith("{"):
        return False
    try:
        data = json.loads(text)
    except ValueError:
        return False
    return isinstance(data, dict) and isinstance(data.get("events"), list)


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


def _pair(key: str, value: Any) -> KvPair:
    return KvPair(key, _text(value), True)


def _rebuild(winlog: dict[str, Any]) -> list[KvPair]:
    process = winlog.get("process") or {}
    thread = process.get("thread") or {}
    keywords = winlog.get("keywords") or []
    keyword = next((_KEYWORDS[k] for k in keywords if k in _KEYWORDS), "0x0")
    task = _text(winlog.get("task"))
    pairs = [
        _pair("System.Provider.Name", winlog.get("provider_name")),
        *([_pair("System.Provider.Guid", guid)] if (guid := winlog.get("provider_guid")) else []),
        _pair("System.EventID", winlog.get("event_id")),
        _pair("System.Version", winlog.get("version", 0)),
        _pair("System.Level", _LEVELS.get(_text(winlog.get("level")), "4")),
        _pair("System.Task", task if task.isdigit() else "0"),
        _pair("System.Opcode", _OPCODES.get(_text(winlog.get("opcode")), "0")),
        _pair("System.Keywords", keyword),
        _pair("System.TimeCreated.SystemTime", winlog.get("time_created")),
        _pair("System.EventRecordID", winlog.get("record_id")),
        _pair("System.Correlation", ""),
        _pair("System.Execution.ProcessID", process.get("pid")),
        _pair("System.Execution.ThreadID", thread.get("id")),
        _pair("System.Channel", winlog.get("channel")),
        _pair("System.Computer", winlog.get("computer_name")),
        _pair("System.Security", ""),
    ]
    data = winlog.get("event_data") or {}
    return pairs + [_pair(f"EventData.{name}", value) for name, value in data.items()]


def event_of(event: Any) -> WinEvent:
    """One Winlogbeat event; raises WinlogbeatError when it is not a Windows event."""
    if not isinstance(event, dict) or not isinstance(event.get("winlog"), dict):
        raise WinlogbeatError("not a Winlogbeat event (no winlog object)")
    original = (event.get("event") or {}).get("original")
    if isinstance(original, str) and original.strip().startswith("<"):
        try:
            return WinEvent(parse_xml(original), original, True)
        except XmlParseError as exc:
            raise WinlogbeatError(f"event.original is not valid XML: {exc}") from exc
    winlog = event["winlog"]
    if winlog.get("event_id") is None:
        raise WinlogbeatError("winlog.event_id is missing")
    return WinEvent(_rebuild(winlog), json.dumps(event, separators=(",", ":")), False)


def parse_document(text: str) -> list[WinEvent | WinlogbeatError]:
    """Every event of the document; an event that cannot be read is its error instead."""
    out: list[WinEvent | WinlogbeatError] = []
    for event in json.loads(text)["events"]:
        try:
            out.append(event_of(event))
        except WinlogbeatError as exc:
            out.append(exc)
    return out
