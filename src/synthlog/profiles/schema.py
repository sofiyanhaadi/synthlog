"""Vendor profile schema: the declarative format every log type is described in.

A profile lists the fields of one log type in output order. Each field takes its value from
exactly one source: a constant, a context reference (`from`), a generator (`gen`), a pool
item attribute (`pool` + `attr`), a template over other fields, or a random choice from
`enum`. The render engine (not this module) turns a profile plus a context into log lines.

Context roots usable in `from` and `match`:
- `device`: the sending device (hostname, serial, tz_offset, ...)
- `host`, `user`: entities from the environment
- `activity`: the activity being rendered (src.ip, dst.ip, dst.name, cve, service, outcome, ...).
  A web request also has http.host, http.path and http.method
- `event`: another field of the same event, by name
- `env`: environment-wide values (org.timezone, ...)
- `run`: run-wide values (seed, ...)
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import date
from typing import Annotated, Any, Literal, get_args

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    field_validator,
    model_validator,
)

Scalar = str | int | float | bool

PROFILE_ID_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+\.[a-z0-9_]+$")
NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
SAMPLE_REF_RE = re.compile(r"^(elastic-integrations@[0-9a-f]{7,40}:\S+|synthlog:samples/\S+)$")
TEMPLATE_REF_RE = re.compile(r"\{([^{}]+)\}")
ACTIVITY_PREFIX = "activity."  # `{activity.dst.ip}` in a template, unless a field has that name

ActivityType = Literal[
    "net.connection",
    "net.exploit",
    "auth.logon",
    "account.change",
    "host.process",
    "host.network",
    "host.file",
]
ACTIVITY_TYPES: tuple[str, ...] = get_args(ActivityType)
CONTEXT_ROOTS = frozenset({"device", "host", "user", "activity", "event", "env", "run"})
GENERATORS = frozenset(
    {
        # time.local/utc/iso/iso_local take args offset_s and jitter_s (shift the event time)
        "time.local",  # event time in the device timezone, formatted with `fmt`
        "time.utc",  # event time in UTC, formatted with `fmt`
        "time.iso",  # ISO 8601 UTC with milliseconds and `Z`
        "time.iso_local",  # ISO 8601 in the device zone, milliseconds and `+HH:MM`
        "time.epoch_s",
        "time.epoch_ms",
        "time.epoch_ns",
        "uuid",
        "counter",  # per device, args: start (default 1), width (zero-pad to text)
        "int",  # args: min, max
        "hex",  # args: length, prefix (`0x`), pad (false: no leading zeros)
        "hex_list",  # `{0x5e819dc3,0x0,0x353707c7,0xee78a1dc}`; args: count, bits, first_epoch, ...
        "ip",  # args: cidr (default: a documentation range)
    }
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


def _check_ref(value: str) -> str:
    root = value.split(".", 1)[0]
    if root not in CONTEXT_ROOTS or "." not in value:
        raise ValueError(
            f"'{value}' must be <root>.<name> with root one of: {', '.join(sorted(CONTEXT_ROOTS))}"
        )
    return value


class ValueSpec(_Strict):
    """Where a value comes from. Exactly one source, or `enum` alone for a random choice."""

    const: Scalar | None = None
    from_: str | None = Field(
        None, alias="from", description="Context reference, e.g. device.hostname."
    )
    gen: str | None = Field(None, description="Generator name, e.g. time.epoch_ns.")
    args: dict[str, Any] = Field(default_factory=dict, description="Generator arguments.")
    pool: str | None = Field(None, description="Pool name; one item is picked per event.")
    attr: str | None = Field(None, description="Attribute of the picked pool item.")
    match: dict[str, str] = Field(
        default_factory=dict,
        description="Pick only pool items whose attribute equals a context value, "
        "e.g. {cve: activity.cve}.",
    )
    template: str | None = Field(None, description="String with {field} placeholders.")
    list_: list[ValueSpec] | None = Field(
        None, alias="list", description="A JSON array; every item is a value spec."
    )
    object_: dict[str, ValueSpec] | None = Field(
        None, alias="object", description="A JSON object; every member is a value spec."
    )
    split: str | None = Field(
        None, description="Split a string value on this separator into a list (JSON arrays)."
    )
    omit_empty: bool = Field(
        False,
        description="Inside `list` or `object`: leave this item out when it resolves to nothing "
        "(None or an empty string).",
    )
    enum: list[Scalar] | None = Field(
        None, description="Allowed values; random choice if no source."
    )
    map: dict[str, Scalar] | None = Field(
        None, description="Translate the value through this table."
    )
    default: Scalar | None = Field(None, description="Used when the source yields nothing.")
    fmt: str | None = Field(
        None,
        description="strftime format for time generators; `%L` is milliseconds (3 digits).",
    )

    @field_validator("from_")
    @classmethod
    def _from_ref(cls, value: str | None) -> str | None:
        return None if value is None else _check_ref(value)

    @field_validator("gen")
    @classmethod
    def _known_gen(cls, value: str | None) -> str | None:
        if value is not None and value not in GENERATORS:
            raise ValueError(f"unknown generator '{value}'; known: {', '.join(sorted(GENERATORS))}")
        return value

    @field_validator("list_", mode="before")
    @classmethod
    def _list_shorthand(cls, value: Any) -> Any:
        return [_as_value_spec(v) for v in value] if isinstance(value, list) else value

    @field_validator("object_", mode="before")
    @classmethod
    def _object_shorthand(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {k: _as_value_spec(v) for k, v in value.items()}
        return value

    @field_validator("match")
    @classmethod
    def _match_refs(cls, value: dict[str, str]) -> dict[str, str]:
        for ref in value.values():
            _check_ref(ref)
        return value

    @model_validator(mode="after")
    def _one_source(self) -> ValueSpec:
        names = {
            "const": "const",
            "from_": "from",
            "gen": "gen",
            "pool": "pool",
            "template": "template",
            "list_": "list",
            "object_": "object",
        }
        given = [names[k] for k in names if k in self.model_fields_set]
        if len(given) > 1:
            raise ValueError(f"use only one value source, got: {', '.join(given)}")
        if not given and not self.enum:
            raise ValueError(
                "needs a value source: const, from, gen, pool, template, list, object, or enum"
            )
        if self.pool is not None and not self.attr:
            raise ValueError("'pool' needs 'attr'")
        if self.pool is None and (self.attr or self.match):
            raise ValueError("'attr' and 'match' are only valid with 'pool'")
        return self


def _as_value_spec(value: Any) -> Any:
    """Allow a bare scalar (shorthand for `const`) or a bare list (shorthand for `list`) where
    a ValueSpec is expected."""
    if isinstance(value, str | int | float | bool):
        return {"const": value}
    if isinstance(value, list):
        return {"list": value}
    return value


def field_matches(pattern: str, name: str) -> bool:
    """A field name, or a `prefix.*` pattern that stands for every field under that prefix."""
    if pattern.endswith(".*"):
        return name.startswith(pattern[:-1])
    return pattern == name


def nested_specs(spec: ValueSpec) -> list[ValueSpec]:
    """`spec` and every spec inside its `list` and `object` sources."""
    found = [spec]
    for child in [*(spec.list_ or []), *(spec.object_ or {}).values()]:
        found += nested_specs(child)
    return found


class FieldSpec(ValueSpec):
    """One output field, in output order."""

    name: str = Field(description="Output key; dotted names nest in JSON/XML bodies.")
    type: Literal["str", "int", "float", "bool", "ip", "time"] = "str"
    optional: bool = Field(False, description="May be left out when it has no value.")
    internal: bool = Field(
        False, description="Computed for other fields to use, but not written to the output."
    )
    omit_prob: float = Field(
        0.0, ge=0.0, le=1.0, description="Chance to leave out an optional field."
    )
    quote: Literal["auto", "always", "never"] = Field(
        "auto", description="KV quoting override; 'auto' follows the body's quote_mode."
    )

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        if not value or any(c.isspace() for c in value):
            raise ValueError("field name must be non-empty and contain no whitespace")
        return value

    @field_validator("quote", mode="before")
    @classmethod
    def _quote_bool(cls, value: Any) -> Any:
        if value is True:
            return "always"
        if value is False:
            return "never"
        return value


class Envelope(_Strict):
    """Syslog header in front of the body, or none."""

    type: Literal["none", "pri", "rfc3164", "rfc5424"] = "none"
    facility: int = Field(1, ge=0, le=23)
    severity: int | ValueSpec = Field(
        6, description="0-7, or a value spec that yields 0-7 (e.g. mapped from a level field)."
    )
    hostname: ValueSpec | None = Field(None, description="Defaults to device.hostname.")
    app_name: ValueSpec | None = None
    procid: ValueSpec | None = None
    msgid: ValueSpec | None = None
    timezone: Literal["device", "utc"] = Field("device", description="Header timestamp zone.")

    @field_validator("severity", mode="before")
    @classmethod
    def _severity_range(cls, value: Any) -> Any:
        if isinstance(value, int) and not 0 <= value <= 7:
            raise ValueError("severity must be 0-7")
        return value


class KvBody(_Strict):
    type: Literal["kv"]
    pair_sep: str = " "
    assign: str = "="
    quote_char: str = '"'
    quote_mode: Literal["auto", "strings", "always", "never"] = Field(
        "auto",
        description="auto: quote only when needed; strings: quote str-typed fields; "
        "always / never: as named.",
    )
    escape: dict[str, str] = Field(
        default_factory=lambda: {'"': '\\"'}, description="Replacements inside quoted values."
    )
    prefix: str = ""
    suffix: str = ""


class CsvBody(_Strict):
    type: Literal["csv"]
    sep: str = ","
    quote_char: str = '"'
    quote_mode: Literal["minimal", "always", "never"] = "minimal"
    escape_quote: Literal["double", "backslash"] = "double"


class JsonBody(_Strict):
    type: Literal["json"]
    style: Literal["generic", "wazuh_eventchannel"] = "generic"
    compact: bool = Field(True, description="No space after `,` and `:`.")
    ensure_ascii: bool = Field(False, description="Escape non-ASCII characters as \\uXXXX.")


class XmlBody(_Strict):
    """A Windows event as one line of XML (`System` and `EventData`).

    Field names say where a value goes: `System.<Element>` or `System.<Element>.<Attribute>`
    (`System.EventID`, `System.Provider.Name`, `System.TimeCreated.SystemTime`) fill the fixed
    `System` section; any other `<group>.<Name>` is an EventData item `<Data Name='Name'>`,
    where `<group>` (e.g. `EventData` or the event ID) only keeps the names of different event
    types apart.
    """

    type: Literal["xml"]
    style: Literal["windows_event"] = "windows_event"
    empty: Literal["self_closing", "pair"] = Field(
        "self_closing",
        description="An empty Data value: `<Data Name='X'/>` or `<Data Name='X'></Data>`.",
    )
    attr_quote: Literal["'", '"'] = Field(
        "'", description="Quote character of attribute values (Windows writes `'`)."
    )


CEF_SEVERITY_WORDS = ("Unknown", "Low", "Medium", "High", "Very-High")
_LEEF_HEX_RE = re.compile(r"^0?x([0-9A-Fa-f]{1,4})$", re.IGNORECASE)


def cef_severity_ok(text: str) -> bool:
    """True for a CEF severity: an integer 0-10 or one of Unknown, Low, Medium, High, Very-High."""
    return text in CEF_SEVERITY_WORDS or (text.isascii() and text.isdigit() and int(text) <= 10)


def leef_delimiter(text: str) -> str:
    """The attribute delimiter character a LEEF 2.0 `DelimiterCharacter` stands for.

    One character stands for itself; `0x`/`x` followed by 1-4 hex digits (`x09`, `0x5E`) is
    that code point (IBM LEEF guide). Raises ValueError for anything else.
    """
    if len(text) == 1:
        return text
    found = _LEEF_HEX_RE.match(text)
    if found is None:
        raise ValueError(
            f"'{text}' is not one character or a hex code like 'x09' or '0x5E' (1-4 hex digits)"
        )
    code = int(found[1], 16)
    if code == 0 or 0xD800 <= code <= 0xDFFF:
        raise ValueError(f"'{text}' is not a usable character code")
    return chr(code)


class CefHeader(_Strict):
    """Which profile field fills each CEF header slot (the field names, not values).

    The defaults are the CEF names, so a profile that names its fields `deviceVendor`,
    `deviceProduct`, `deviceVersion`, `deviceEventClassId`, `name` and `severity` needs no
    `header` block. These fields go to the header in that order; every other non-internal
    field is an extension key=value pair, in profile order.
    """

    device_vendor: str = "deviceVendor"
    device_product: str = "deviceProduct"
    device_version: str = "deviceVersion"
    device_event_class_id: str = "deviceEventClassId"
    name: str = "name"
    severity: str = "severity"


class CefBody(_Strict):
    """ArcSight CEF: `CEF:Version|Vendor|Product|Version|EventClassID|Name|Severity|Extension`.

    Header fields escape `\\` and `|` with a backslash. The extension is space-separated
    `key=value` where a value escapes `\\` and `=`, and a line break is written `\\n` / `\\r`.
    The six header fields come from the profile fields named in `header`; every other
    non-internal field becomes an extension pair, in profile order. Severity must be 0-10 or
    Unknown, Low, Medium, High, Very-High. The per-field `quote` setting does not apply.
    """

    type: Literal["cef"]
    version: int = Field(0, ge=0, le=1, description="The CEF version in `CEF:<version>`.")
    header: CefHeader = Field(
        default_factory=CefHeader,
        description="Profile field name for each header slot; all other fields are the extension.",
    )

    @property
    def header_fields(self) -> list[str]:
        """Field names in header order."""
        h = self.header
        return [
            h.device_vendor,
            h.device_product,
            h.device_version,
            h.device_event_class_id,
            h.name,
            h.severity,
        ]


class LeefHeader(_Strict):
    """Which profile field fills each LEEF header slot (see `CefHeader`)."""

    vendor: str = "vendor"
    product: str = "product"
    version: str = "version"
    event_id: str = "eventId"


class LeefBody(_Strict):
    """IBM QRadar LEEF: `LEEF:1.0|Vendor|Product|Version|EventID|` then attributes, or
    `LEEF:2.0|Vendor|Product|Version|EventID|DelimiterCharacter|` then attributes.

    Attributes are `key=value` joined by the delimiter: always a tab in 1.0; in 2.0 one
    character or a hex code (`x09`, `0x5E`) written in the header. LEEF defines no escaping, so
    synthlog keeps lines parseable by replacing line breaks with a space, the delimiter inside
    a value with a space (an underscore when the delimiter is a space) and `|` inside a header
    field with `/`. The header fields come from the profile fields named in `header`; every
    other non-internal field is an attribute, in profile order.
    """

    type: Literal["leef"]
    version: Literal["1.0", "2.0"] = "2.0"
    delimiter: str = Field(
        "\t", description="Attribute delimiter (2.0 only): one character or a hex code."
    )
    header: LeefHeader = Field(
        default_factory=LeefHeader,
        description="Profile field name for each header slot; all other fields are attributes.",
    )

    @field_validator("version", mode="before")
    @classmethod
    def _version_text(cls, value: Any) -> Any:
        return f"{value:.1f}" if isinstance(value, float) else value

    @model_validator(mode="after")
    def _delimiter_ok(self) -> LeefBody:
        try:
            char = leef_delimiter(self.delimiter)
        except ValueError as exc:
            raise ValueError(f"delimiter {exc}") from None
        if char in "=\r\n":
            raise ValueError("delimiter cannot be '=' or a line break")
        if self.version == "1.0" and char != "\t":
            raise ValueError("LEEF 1.0 attributes are separated by a tab; use version 2.0")
        return self

    @property
    def delimiter_char(self) -> str:
        return leef_delimiter(self.delimiter) if self.version == "2.0" else "\t"

    @property
    def header_fields(self) -> list[str]:
        h = self.header
        return [h.vendor, h.product, h.version, h.event_id]

    @property
    def delimiter_text(self) -> str:
        """The delimiter as written in the LEEF 2.0 header."""
        char = self.delimiter_char
        if len(self.delimiter) > 1:
            return self.delimiter
        if char.isprintable() and not char.isspace() and char != "|":
            return char
        return f"x{ord(char):02X}"


_TEXT_PART_RE = re.compile(r"\{\{|\}\}|\{([^{}\s]+)\}|[{}]")


def text_parts(template: str) -> list[tuple[str, str]]:
    """A text template as ("text", literal) and ("field", name) parts, in order.

    `{{` and `}}` are literal braces; a brace on its own raises ValueError.
    """
    parts: list[tuple[str, str]] = []

    def literal(text: str) -> None:
        if parts and parts[-1][0] == "text":
            text = parts.pop()[1] + text
        if text:
            parts.append(("text", text))

    position = 0
    for match in _TEXT_PART_RE.finditer(template):
        literal(template[position : match.start()])
        position = match.end()
        if match[1] is not None:
            parts.append(("field", match[1]))
        elif len(match[0]) == 2:
            literal(match[0][0])
        else:
            raise ValueError(
                f"unmatched '{match[0]}' at position {match.start()} of '{template}'; "
                "write '{field}', or '{{' and '}}' for literal braces"
            )
    literal(template[position:])
    return parts


class TextBody(_Strict):
    """Free text: a message whose wording depends on the event type (Cisco ASA, many daemons).

    Each event type has its own template, text with `{field}` where a field's value goes; a
    literal brace is written twice. `prefix` is the part every message starts with. Text has no
    quoting or escaping: a line break inside a value is written as a space.

    The same templates read a line back. A field of type `int`, `float` or `ip` and a generated
    time only match text of that form, any other field matches the shortest text that fits; a
    field an event type sets to a constant (its message ID, say) must have that value. Of
    several templates that fit a line, the one with the most fixed text wins.
    """

    type: Literal["text"]
    prefix: str = Field("", description="Start of every message, e.g. `{time} {host} : `.")
    templates: dict[str, str] = Field(
        min_length=1, description="Event type name to its message, e.g. `Deny {proto} src {src}`."
    )
    # what the profile says about the fields, filled in by `Profile`; the parser reads it
    _types: dict[str, str] = PrivateAttr(default_factory=dict)
    _times: dict[str, str] = PrivateAttr(default_factory=dict)  # strftime pattern of time fields
    _fixed: dict[str, dict[str, str]] = PrivateAttr(default_factory=dict)
    _matchers: Any = PrivateAttr(default=None)

    @model_validator(mode="after")
    def _templates_ok(self) -> TextBody:
        for text in (self.prefix, *self.templates.values()):
            text_parts(text)
            if "\n" in text or "\r" in text:
                raise ValueError("a template is one line: no line breaks")
        return self

    def parts(self, event_type: str) -> list[tuple[str, str]]:
        """The whole message of one event type, prefix included."""
        return text_parts(self.prefix + self.templates[event_type])


Body = Annotated[
    KvBody | CsvBody | JsonBody | XmlBody | CefBody | LeefBody | TextBody,
    Field(discriminator="type"),
]


class Format(_Strict):
    """One on-the-wire representation: envelope plus body."""

    name: str = Field("default", description="Representation name, e.g. xml.")
    envelope: Envelope = Field(default_factory=Envelope)
    body: Body
    samples: list[str] = Field(
        default_factory=list,
        description="Sample references that show this representation; when empty, "
        "`provenance.samples` are used.",
    )

    @field_validator("samples")
    @classmethod
    def _sample_refs(cls, value: list[str]) -> list[str]:
        for ref in value:
            if not SAMPLE_REF_RE.match(ref):
                raise ValueError(
                    f"'{ref}' is not 'elastic-integrations@<commit>:<path>' "
                    "or 'synthlog:samples/<path>'"
                )
        return value


class EventType(_Strict):
    """A variant of the log type, e.g. traffic_forward_accept vs traffic_forward_deny."""

    name: str
    weight: float = Field(1.0, gt=0, description="Relative frequency in random selection.")
    set: dict[str, ValueSpec] = Field(default_factory=dict, description="Field value overrides.")
    include: list[str] | None = Field(
        None, description="Only these fields (default: all); `prefix.*` takes a whole group."
    )
    exclude: list[str] = Field(
        default_factory=list, description="Leave these fields out; `prefix.*` takes a group."
    )
    mode1: dict[str, Scalar] = Field(
        default_factory=dict,
        description="Mode 1 only: attributes the made-up activity must have for this event type, "
        "e.g. {proto: udp, dst.port: 53}. A scenario's own activity is never changed.",
    )

    @field_validator("set", mode="before")
    @classmethod
    def _shorthand(cls, value: Any) -> Any:
        return {k: _as_value_spec(v) for k, v in (value or {}).items()}


class PoolItem(BaseModel):
    """One realistic value set, e.g. an IPS signature keyed by CVE. Extra keys are attributes."""

    model_config = ConfigDict(extra="allow")

    verified: bool = Field(
        False,
        description="True when the value was seen in a real sample or read from the vendor's "
        "official page.",
    )
    weight: float = Field(1.0, gt=0)
    source: str | None = Field(
        None, description="Sample reference or vendor page URL the value came from."
    )
    synthetic: bool = Field(
        False,
        description="True for an entry an agent invented because no real vendor value could be "
        "found. Needs 'verified: false' and 'source: synthetic'; listed by `profile validate` "
        "and counted in run.json, never marked in the log line.",
    )

    @model_validator(mode="after")
    def _scalar_attrs(self) -> PoolItem:
        for key, value in (self.model_extra or {}).items():
            if not isinstance(value, str | int | float | bool):
                raise ValueError(f"pool attribute '{key}' must be a scalar")
        if self.synthetic:
            if self.verified:
                raise ValueError("a synthetic pool entry cannot be 'verified: true'")
            if self.source != SYNTHETIC_SOURCE:
                raise ValueError("a synthetic pool entry needs 'source: synthetic'")
        elif self.source == SYNTHETIC_SOURCE:
            raise ValueError("'source: synthetic' needs 'synthetic: true'")
        return self

    @property
    def label(self) -> str:
        return pool_item_label(self.model_extra or {})


SYNTHETIC_SOURCE = "synthetic"
_LABEL_KEYS = ("cve", "name", "id")
_NOT_ATTRS = frozenset({"verified", "weight", "source", "synthetic"})


def synthetic_entries(pools: Mapping[str, list[PoolItem]]) -> dict[str, list[str]]:
    """Labels of the synthetic items per pool (pools without any are left out)."""
    found = {k: [i.label for i in items if i.synthetic] for k, items in pools.items()}
    return {k: labels for k, labels in found.items() if labels}


def pool_item_label(attrs: Mapping[str, Any]) -> str:
    """A short name for a pool item: its cve, name or id, else its first attribute."""
    for key in _LABEL_KEYS:
        if attrs.get(key) not in (None, ""):
            return str(attrs[key])
    for key, value in attrs.items():
        if key not in _NOT_ATTRS and value not in (None, ""):
            return str(value)
    return "(unnamed)"


class EdgeCase(_Strict):
    field: str
    value: Scalar
    source: str = Field("generic", description="'generic' or a sample reference.")
    event_types: list[str] | None = Field(None, description="Limit to these event types.")


class Observe(_Strict):
    """Which activity this log type records, and how (Mode 2 routing)."""

    activity: ActivityType
    when: dict[str, Scalar] = Field(
        default_factory=dict, description="Conditions on the device or activity."
    )
    event_type: str
    set: dict[str, ValueSpec] = Field(default_factory=dict, description="Field value overrides.")

    @field_validator("set", mode="before")
    @classmethod
    def _shorthand(cls, value: Any) -> Any:
        return {k: _as_value_spec(v) for k, v in (value or {}).items()}


class TimeRules(_Strict):
    tz: Literal["device", "utc"] = Field("device", description="Zone for time.local values.")


class SiemExpectation(_Strict):
    """What a SIEM should do with these logs; checked by `profile validate --<siem>`."""

    decoder: str | list[str] | None = Field(
        None,
        description="Expected decoder, or a list of accepted decoders when the SIEM picks one by "
        "content (e.g. Wazuh FortiGate v5 or v6).",
    )
    rules: dict[str, str | int] = Field(
        default_factory=dict, description="Event type or event ID to expected rule ID."
    )
    representation: str | None = Field(
        None,
        description="Representation sent to the SIEM (default: the one given on the command "
        "line, else the profile's main format), e.g. wazuh_eventchannel for Windows.",
    )
    log_format: str | None = Field(
        None, description="Log format named in the SIEM request (Wazuh logtest `log_format`)."
    )
    location: str | None = Field(
        None, description="Log location named in the SIEM request (Wazuh logtest `location`)."
    )
    fields: list[str] = Field(
        default_factory=list,
        description="Dotted field paths the SIEM must decode from every line (e.g. "
        "win.system.eventID).",
    )
    rules_check: Literal["logtest", "definition"] = Field(
        "logtest",
        description="How `rules` are checked: `logtest` compares the rule each line fires; "
        "`definition` reads the rule definitions from the SIEM API and checks that each rule "
        "exists and names the event ID, for events the SIEM's test endpoint cannot run through "
        "its rules (Wazuh Windows rules need the agent-only windows_eventchannel decoder).",
    )
    note: str | None = None

    @field_validator("decoder")
    @classmethod
    def _decoder(cls, value: str | list[str] | None) -> str | list[str] | None:
        names = [value] if isinstance(value, str) else (value or [])
        if value is not None and (not names or any(not n.strip() for n in names)):
            raise ValueError("decoder must be a name or a non-empty list of names")
        if len(set(names)) != len(names):
            raise ValueError("decoder list has duplicates")
        return value

    @property
    def decoders(self) -> list[str]:
        """Accepted decoder names (empty when only rules are checked)."""
        if self.decoder is None:
            return []
        return [self.decoder] if isinstance(self.decoder, str) else list(self.decoder)


class Author(_Strict):
    agent: str | None = None
    model: str | None = None
    name: str | None = None
    date: date


class Reviewer(_Strict):
    name: str
    date: date
    sha256: str | None = Field(
        None,
        pattern=r"^[0-9a-f]{64}$",
        description="Content digest recorded by `profile approve`; a later edit makes it stale.",
    )


class Provenance(_Strict):
    samples: list[str] = Field(min_length=1, description="source@version:path references.")
    select: dict[str, Scalar] = Field(
        default_factory=dict,
        description="Only sample lines whose parsed fields equal these values are this log "
        "type's reference, e.g. {type: utm, subtype: ips} in a file mixing several log types.",
    )
    authored_by: Author | None = None
    reviewed_by: Reviewer | None = None

    @field_validator("samples")
    @classmethod
    def _refs(cls, value: list[str]) -> list[str]:
        for ref in value:
            if not SAMPLE_REF_RE.match(ref):
                raise ValueError(
                    f"'{ref}' is not 'elastic-integrations@<commit>:<path>' "
                    "or 'synthlog:samples/<path>'"
                )
        return value


def _time_pattern(spec: ValueSpec) -> str | None:
    """The strftime pattern of a field that writes a text time, else None."""
    if spec.gen in ("time.local", "time.utc"):
        return spec.fmt or "%Y-%m-%dT%H:%M:%S"
    return {"time.iso": "%Y-%m-%dT%H:%M:%S.%LZ", "time.iso_local": "%Y-%m-%dT%H:%M:%S.%L%z"}.get(
        spec.gen or ""
    )


class Profile(_Strict):
    """A vendor log type, e.g. fortinet.fortigate.utm_ips."""

    id: str = Field(description="vendor.product.log_type, lowercase with underscores.")
    vendor: str
    product: str
    log_type: str
    version_ref: str | None = Field(None, description="Product version the format matches.")
    revision: int = Field(1, ge=1, description="Increase on every change.")
    status: Literal["draft", "validated", "approved"] = "draft"
    description: str = ""
    provenance: Provenance
    time: TimeRules = Field(default_factory=TimeRules)
    format: Format
    representations: list[Format] = Field(
        default_factory=list, description="Alternative representations, selected by name."
    )
    fields: list[FieldSpec] = Field(min_length=1)
    event_types: list[EventType] = Field(default_factory=lambda: [EventType(name="default")])
    pools: dict[str, list[PoolItem]] = Field(default_factory=dict)
    edge_cases: list[EdgeCase] = Field(default_factory=list)
    observes: list[Observe] = Field(default_factory=list)
    validation: dict[str, SiemExpectation] = Field(
        default_factory=dict, description="Expectations per SIEM, e.g. wazuh."
    )

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not PROFILE_ID_RE.match(value):
            raise ValueError("id must be vendor.product.log_type (lowercase, digits, underscores)")
        return value

    @model_validator(mode="after")
    def _describe_text(self) -> Profile:
        """Tell each text body the field types and the values its event types fix."""
        fixed = {
            e.name: {
                name: str(spec.const)
                for name, spec in e.set.items()
                if isinstance(spec.const, str | int)
                and not isinstance(spec.const, bool)
                and spec.map is None
            }
            for e in self.event_types
        }
        for fmt in (self.format, *self.representations):
            if isinstance(fmt.body, TextBody):
                fmt.body._types = {f.name: f.type for f in self.fields}
                fmt.body._times = {
                    f.name: pattern for f in self.fields if (pattern := _time_pattern(f))
                }
                fmt.body._fixed = fixed
                fmt.body._matchers = None
        return self

    @property
    def family(self) -> str:
        """vendor.product, the value devices refer to as profile_family."""
        return ".".join(self.id.split(".")[:2])

    @property
    def representation_names(self) -> list[str]:
        return [self.format.name, *(f.name for f in self.representations)]


# --- cross-reference checks -----------------------------------------------------------------


class ReferenceIssue(BaseModel):
    path: str
    message: str


def _spec_refs(
    spec: ValueSpec, path: str, fields: set[str], pools: set[str]
) -> list[ReferenceIssue]:
    issues = []
    for part in nested_specs(spec):
        if part.pool is not None and part.pool not in pools:
            issues.append(
                ReferenceIssue(path=f"{path}.pool", message=f"unknown pool '{part.pool}'")
            )
        refs = [part.from_] if part.from_ else []
        refs += list(part.match.values())
        for ref in refs:
            root, _, name = ref.partition(".")
            if root == "event" and name not in fields:
                issues.append(ReferenceIssue(path=path, message=f"'{ref}' refers to unknown field"))
        for name in TEMPLATE_REF_RE.findall(part.template or ""):
            if name not in fields and not name.startswith(ACTIVITY_PREFIX):
                issues.append(
                    ReferenceIssue(path=f"{path}.template", message=f"unknown field '{{{name}}}'")
                )
    return issues


def _field_deps(spec: ValueSpec) -> set[str]:
    deps: set[str] = set()
    for part in nested_specs(spec):
        deps |= set(TEMPLATE_REF_RE.findall(part.template or ""))
        for ref in [part.from_, *part.match.values()]:
            if ref and ref.startswith("event."):
                deps.add(ref.split(".", 1)[1])
    return deps


def _cycle(graph: dict[str, set[str]]) -> list[str] | None:
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(node: str) -> list[str] | None:
        state[node] = 1
        stack.append(node)
        for dep in sorted(graph.get(node, ())):
            if state.get(dep) == 1:
                return stack[stack.index(dep) :] + [dep]
            if dep in graph and state.get(dep) is None and (found := visit(dep)):
                return found
        stack.pop()
        state[node] = 2
        return None

    for node in graph:
        if state.get(node) is None and (found := visit(node)):
            return found
    return None


def _static_values(spec: ValueSpec) -> list[str] | None:
    """Every value `spec` can give when that is known up front (None when it depends on data)."""
    if spec.map is not None:
        found = [str(v) for v in spec.map.values()]
        return found + ([str(spec.default)] if spec.default is not None else [])
    if "const" in spec.model_fields_set:
        return [str(spec.const)]
    if spec.enum and not spec.gen and spec.pool is None and spec.template is None:
        return [str(v) for v in spec.enum]
    return None


def _check_event_body(
    fmt: Format, base: str, profile: Profile, field_set: set[str]
) -> list[ReferenceIssue]:
    """CEF and LEEF: header fields exist, extension keys are legal, CEF severity is valid."""
    body = fmt.body
    if not isinstance(body, CefBody | LeefBody):
        return []
    issues: list[ReferenceIssue] = []
    header = body.header_fields
    for role, name in body.header.model_dump().items():
        if name not in field_set:
            issues.append(
                ReferenceIssue(
                    path=f"{base}.body.header.{role}",
                    message=f"header field '{name}' is not one of the profile fields",
                )
            )
    banned = "=" if isinstance(body, CefBody) else "=" + body.delimiter_char
    for i, spec in enumerate(profile.fields):
        if spec.name in header or spec.internal:
            continue
        if any(c in spec.name for c in banned):
            what = "'='" if banned == "=" else "'=' or the attribute delimiter"
            issues.append(
                ReferenceIssue(
                    path=f"fields[{i}].name",
                    message=f"a {body.type.upper()} key cannot contain {what}: '{spec.name}'",
                )
            )
    if isinstance(body, CefBody):
        sev = body.header.severity
        sources = [(f"fields[{i}]", f) for i, f in enumerate(profile.fields) if f.name == sev]
        sources += [
            (f"event_types[{i}].set.{sev}", e.set[sev])
            for i, e in enumerate(profile.event_types)
            if sev in e.set
        ]
        for path, spec in sources:
            for value in _static_values(spec) or []:
                if not cef_severity_ok(value):
                    issues.append(
                        ReferenceIssue(
                            path=path,
                            message=f"CEF severity '{value}' must be 0-10 or one of "
                            + ", ".join(CEF_SEVERITY_WORDS),
                        )
                    )
    return issues


def _check_text_body(
    fmt: Format, base: str, profile: Profile, field_set: set[str]
) -> list[ReferenceIssue]:
    """Text: one template per event type, and every field in it is one the event type fills."""
    body = fmt.body
    if not isinstance(body, TextBody):
        return []
    issues: list[ReferenceIssue] = []
    events = {e.name: e for e in profile.event_types}
    for name in events.keys() - body.templates.keys():
        issues.append(
            ReferenceIssue(
                path=f"{base}.body.templates", message=f"event type '{name}' has no template"
            )
        )
    for name in body.templates:
        path = f"{base}.body.templates.{name}"
        event = events.get(name)
        if event is None:
            issues.append(ReferenceIssue(path=path, message="unknown event type"))
            continue
        for ref in dict.fromkeys(text for kind, text in body.parts(name) if kind == "field"):
            if ref not in field_set:
                issues.append(ReferenceIssue(path=path, message=f"unknown field '{{{ref}}}'"))
            elif (
                event.include is not None and not any(field_matches(p, ref) for p in event.include)
            ) or any(field_matches(p, ref) for p in event.exclude):
                issues.append(
                    ReferenceIssue(
                        path=path, message=f"field '{ref}' is left out by the event type"
                    )
                )
    return sorted(issues, key=lambda i: (i.path, i.message))


def check_references(profile: Profile) -> list[ReferenceIssue]:
    """Checks that span several parts of a profile; empty list means consistent."""
    issues: list[ReferenceIssue] = []
    fields = [f.name for f in profile.fields]
    field_set = set(fields)
    pools = set(profile.pools)
    seen: set[str] = set()
    for i, name in enumerate(fields):
        if name in seen:
            issues.append(
                ReferenceIssue(path=f"fields[{i}].name", message=f"duplicate field '{name}'")
            )
        seen.add(name)
    for i, spec in enumerate(profile.fields):
        issues += _spec_refs(spec, f"fields[{i}]", field_set, pools)

    names = profile.representation_names
    for i, name in enumerate(names):
        if name in names[:i]:
            where = "format.name" if i == 0 else f"representations[{i - 1}].name"
            issues.append(ReferenceIssue(path=where, message=f"duplicate representation '{name}'"))
    for r, fmt in enumerate([profile.format, *profile.representations]):
        base = "format" if r == 0 else f"representations[{r - 1}]"
        env = fmt.envelope
        for key in ("severity", "hostname", "app_name", "procid", "msgid"):
            spec = getattr(env, key)
            if isinstance(spec, ValueSpec):
                issues += _spec_refs(spec, f"{base}.envelope.{key}", field_set, pools)

    for r, fmt in enumerate([profile.format, *profile.representations]):
        base = "format" if r == 0 else f"representations[{r - 1}]"
        issues += _check_event_body(fmt, base, profile, field_set)
        issues += _check_text_body(fmt, base, profile, field_set)

    event_names = [e.name for e in profile.event_types]
    for i, event in enumerate(profile.event_types):
        path = f"event_types[{i}]"
        if not NAME_RE.match(event.name):
            issues.append(ReferenceIssue(path=f"{path}.name", message="use lowercase snake_case"))
        if event.name in event_names[:i]:
            issues.append(ReferenceIssue(path=f"{path}.name", message=f"duplicate '{event.name}'"))
        for key, spec in event.set.items():
            if key not in field_set:
                issues.append(ReferenceIssue(path=f"{path}.set.{key}", message="unknown field"))
            issues += _spec_refs(spec, f"{path}.set.{key}", field_set, pools)
        for key in [*(event.include or []), *event.exclude]:
            if not any(field_matches(key, name) for name in fields):
                issues.append(ReferenceIssue(path=path, message=f"unknown field '{key}'"))

    for i, case in enumerate(profile.edge_cases):
        if case.field not in field_set:
            issues.append(ReferenceIssue(path=f"edge_cases[{i}].field", message="unknown field"))
        for name in case.event_types or []:
            if name not in event_names:
                issues.append(
                    ReferenceIssue(path=f"edge_cases[{i}].event_types", message=f"unknown '{name}'")
                )

    for i, obs in enumerate(profile.observes):
        path = f"observes[{i}]"
        if obs.event_type not in event_names:
            issues.append(ReferenceIssue(path=f"{path}.event_type", message="unknown event type"))
        for key, spec in obs.set.items():
            if key not in field_set:
                issues.append(ReferenceIssue(path=f"{path}.set.{key}", message="unknown field"))
            issues += _spec_refs(spec, f"{path}.set.{key}", field_set, pools)

    graph = {f.name: _field_deps(f) for f in profile.fields}
    if cycle := _cycle(graph):
        issues.append(
            ReferenceIssue(
                path="fields", message="field references form a cycle: " + " -> ".join(cycle)
            )
        )
    for i, event in enumerate(profile.event_types):  # overrides can add new dependencies
        if not event.set:
            continue
        effective = {**graph, **{k: _field_deps(v) for k, v in event.set.items() if k in graph}}
        if cycle := _cycle(effective):
            issues.append(
                ReferenceIssue(
                    path=f"event_types[{i}].set",
                    message="field references form a cycle: " + " -> ".join(cycle),
                )
            )

    if profile.status == "approved" and profile.provenance.reviewed_by is None:
        issues.append(
            ReferenceIssue(
                path="provenance.reviewed_by", message="approved profiles need a reviewer"
            )
        )
    return issues
