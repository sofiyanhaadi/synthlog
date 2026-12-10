"""Scenario file (SPEC 4.4.4): a timeline of vendor-neutral activities plus background noise.

The schema is structural. Names that must exist in the environment (segments, roles, hosts,
devices) are checked against it by `services.scenario`, which reports the field path of each
problem. Offsets are kept as `+HH:MM:SS` text, rates as `N/s|min|h`, and the duration as written,
so a scenario dumps back to the form it was written in; the `*_seconds` helpers give numbers.
"""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_core import InitErrorDetails, PydanticCustomError

from synthlog.pipeline.patterns import parse_duration
from synthlog.scenario.activity import Activity

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
OFFSET_RE = re.compile(r"^\+(\d{1,3}):([0-5]\d):([0-5]\d)$")
RATE_RE = re.compile(r"^\s*([0-9]*\.?[0-9]+)\s*/\s*(s|min|h)\s*$")
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
SEGMENT_SELECTOR_RE = re.compile(r"^segment:(\S+)$")
ROLE_SELECTOR_RE = re.compile(r"^role:(\S+)$")
_RATE_UNIT_SECONDS = {"s": 1.0, "min": 60.0, "h": 3600.0}

NET_ACTIVITIES = ("net.connection", "net.exploit")
BackgroundActivity = Literal[
    "net.connection",
    "net.exploit",
    "auth.logon",
    "account.change",
    "host.process",
    "host.network",
    "host.file",
]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


def offset_seconds(value: str) -> int:
    """`+00:05:12` to seconds."""
    match = OFFSET_RE.match(value)
    assert match, value
    hours, minutes, seconds = (int(part) for part in match.groups())
    return hours * 3600 + minutes * 60 + seconds


def _line_error(message: str, loc: tuple[str | int, ...], value: Any) -> InitErrorDetails:
    return InitErrorDetails(type=PydanticCustomError("value_error", message), loc=loc, input=value)


class Expect(_Strict):
    """What a SIEM should do with the step's logs. Documentation only; not checked by synthlog."""

    siem: str = Field(description="SIEM name, e.g. wazuh.")
    rule_id: str = Field(description="Rule or alert id expected to fire.")
    note: str | None = None

    @field_validator("rule_id", mode="before")
    @classmethod
    def _text(cls, value: Any) -> Any:
        return str(value) if isinstance(value, int) and not isinstance(value, bool) else value


class _Moment(_Strict):
    id: str = Field(description="Unique in the scenario (steps and red herrings together).")
    at: str = Field(description="Offset from `start`, `+HH:MM:SS`; within the duration.")
    mitre: list[str] = Field(default_factory=list, description="MITRE ATT&CK ids, e.g. T1190.")
    activities: list[Activity] = Field(min_length=1)
    expect: list[Expect] = Field(default_factory=list)
    raw: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Escape hatch: lines written as they are for a device id; not kept "
        "consistent with other sources.",
    )

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not ID_RE.match(value):
            raise ValueError("id may use letters, digits, '_', '-' and '.'")
        return value

    @field_validator("at", mode="before")
    @classmethod
    def _at(cls, value: Any) -> Any:
        # YAML reads an unquoted +12:00:00 as a base-60 integer, which is the same seconds.
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return f"+{value // 3600:02d}:{value // 60 % 60:02d}:{value % 60:02d}"
        return value

    @field_validator("at")
    @classmethod
    def _offset(cls, value: str) -> str:
        if not OFFSET_RE.match(value):
            raise ValueError(f"'{value}' is not an offset; use +HH:MM:SS, e.g. +00:05:12")
        return value

    @field_validator("mitre")
    @classmethod
    def _mitre(cls, value: list[str]) -> list[str]:
        for technique in value:
            if not MITRE_RE.match(technique):
                raise ValueError(f"'{technique}' is not a MITRE technique id (T1190, T1059.001)")
        return value

    @property
    def at_seconds(self) -> int:
        return offset_seconds(self.at)


class Step(_Moment):
    """One thing the attacker (or the environment) does."""


class RedHerring(_Moment):
    """Activity that looks suspicious but is benign; labelled `benign` in the ground truth."""

    note: str = Field(min_length=1, description="Why this is not an attack.")


class BackgroundItem(_Strict):
    """Noise at a rate. Net activities use `from`/`to`; host activities use `hosts`."""

    activity: BackgroundActivity
    from_: str | None = Field(
        None, alias="from", description="Source segment, `segment:NAME` (net.* only)."
    )
    to: str | None = Field(None, description="Destination segment, `segment:NAME` (net.* only).")
    hosts: str | None = Field(None, description="Hosts the activity happens on, `role:NAME`.")
    rate: str = Field(description="Events per `s`, `min` or `h`, e.g. 20/min.")
    pattern: Literal["steady", "diurnal"] = Field(
        "steady",
        description="steady: the rate all the time. diurnal: the rate is the daily mean and "
        "follows working hours of the organization's time zone (busiest at 13:00 local).",
    )

    @field_validator("from_", "to")
    @classmethod
    def _segment(cls, value: str | None) -> str | None:
        if value is not None and not SEGMENT_SELECTOR_RE.match(value):
            raise ValueError(f"'{value}' is not a segment selector; use segment:NAME")
        return value

    @field_validator("hosts")
    @classmethod
    def _role(cls, value: str | None) -> str | None:
        if value is not None and not ROLE_SELECTOR_RE.match(value):
            raise ValueError(f"'{value}' is not a host selector; use role:NAME")
        return value

    @field_validator("rate", mode="before")
    @classmethod
    def _rate(cls, value: Any) -> Any:
        text = str(value)
        match = RATE_RE.match(text)
        if not match or float(match.group(1)) <= 0:
            raise ValueError(f"invalid rate '{text}'; use N/s, N/min or N/h, e.g. 20/min")
        return f"{match.group(1)}/{match.group(2)}"

    @model_validator(mode="after")
    def _selectors(self) -> BackgroundItem:
        if self.activity in NET_ACTIVITIES:
            if self.from_ is None or self.to is None:
                raise ValueError(f"{self.activity} needs 'from' and 'to' (segment:NAME)")
            if self.hosts is not None:
                raise ValueError(f"{self.activity} uses 'from' and 'to', not 'hosts'")
        else:
            if self.hosts is None:
                raise ValueError(f"{self.activity} needs 'hosts' (role:NAME)")
            if self.from_ is not None or self.to is not None:
                raise ValueError(f"{self.activity} uses 'hosts', not 'from' and 'to'")
        return self

    @property
    def per_second(self) -> float:
        value, unit = self.rate.split("/")
        return float(value) / _RATE_UNIT_SECONDS[unit]

    @property
    def segments(self) -> list[tuple[str, str]]:
        """(field, segment name) for each segment selector."""
        pairs = [("from", self.from_), ("to", self.to)]
        return [(field, v.removeprefix("segment:")) for field, v in pairs if v is not None]

    @property
    def role(self) -> str | None:
        return None if self.hosts is None else self.hosts.removeprefix("role:")


class Scenario(_Strict):
    """A scenario: an environment, a start time, and what happens when."""

    id: str = Field(description="Scenario id; names the run folder.")
    environment: str = Field(description="Environment name (in environments/) or file path.")
    start: AwareDatetime = Field(description="Start time with a UTC offset, e.g. ...T07:00:00Z.")
    duration: str = Field(description="Length of the run: 30m, 2h, 1d.")
    seed: int = Field(0, description="Random seed; the same seed gives the same logs.")
    description: str = ""
    background: list[BackgroundItem] = Field(default_factory=list)
    steps: list[Step] = Field(default_factory=list)
    red_herrings: list[RedHerring] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not ID_RE.match(value):
            raise ValueError("id may use letters, digits, '_', '-' and '.'")
        return value

    @field_validator("duration", mode="before")
    @classmethod
    def _duration(cls, value: Any) -> Any:
        text = str(value)
        parse_duration(text)  # ValueError names the accepted forms
        return text

    @property
    def duration_seconds(self) -> float:
        return parse_duration(self.duration)

    @property
    def duration_delta(self) -> timedelta:
        return timedelta(seconds=self.duration_seconds)

    @model_validator(mode="after")
    def _timeline(self) -> Scenario:
        errors: list[InitErrorDetails] = []
        seen: dict[str, str] = {}
        limit = self.duration_seconds
        for key in ("steps", "red_herrings"):
            for i, moment in enumerate(getattr(self, key)):
                if moment.id in seen:
                    message = f"duplicate id '{moment.id}' (also in {seen[moment.id]})"
                    errors.append(_line_error(message, (key, i, "id"), moment.id))
                seen.setdefault(moment.id, f"{key}.{i}")
                if moment.at_seconds > limit:
                    message = (
                        f"offset {moment.at} is after the end of the scenario ({self.duration})"
                    )
                    errors.append(_line_error(message, (key, i, "at"), moment.at))
        if errors:
            raise ValidationError.from_exception_data(type(self).__name__, errors)
        return self
