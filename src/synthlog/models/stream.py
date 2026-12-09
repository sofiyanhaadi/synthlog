"""Stream schema (Mode 1): a weighted mix of profiles, `streams/<id>.yaml` in a workspace."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from synthlog.models.environment import parse_ip
from synthlog.pipeline.patterns import parse_duration, parse_rate

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def parse_percent(value: Any) -> float:
    """`5%`, `5` or `0.5` (as a number: percent) to a percentage between 0 and 100."""
    text = str(value).strip()
    try:
        percent = float(text[:-1] if text.endswith("%") else text)
    except ValueError:
        raise ValueError(f"'{value}' is not a percentage; use e.g. 5% or 0.5%") from None
    if not 0.0 <= percent <= 100.0:
        raise ValueError(f"'{value}' is outside 0%-100%")
    return percent


class StreamSource(BaseModel):
    """One profile in the mix. Sources sharing a `device` name share that device."""

    model_config = ConfigDict(extra="forbid")

    profile: str = Field(description="Profile id, e.g. fortinet.fortigate.utm_ips.")
    device: str | None = Field(
        None, description="Device name (id and hostname); default: the lab device of the family."
    )
    source_ip: str | None = Field(
        None,
        description="Address the device sends from (`--identity bind`); overrides the lab "
        "default and `--env`. Sources sharing a device must agree.",
    )
    weight: float = Field(1.0, gt=0, description="Relative share of the events.")
    event: str | None = Field(None, description="Lock this source to one event type.")
    representation: str | None = Field(
        None, description="Profile representation (default: the primary format)."
    )

    @field_validator("source_ip", mode="before")
    @classmethod
    def _ip(cls, value: Any) -> Any:
        return None if value is None else parse_ip(value)


class Stream(BaseModel):
    """A file in `<workspace>/streams/`: which profiles to fire and in what proportion.

    `rate`, `pattern` and `duration` make the run realtime: events are sent paced in wall-clock
    time (see `pipeline/patterns.py` for the patterns). `--rate`, `--pattern`, `--duration` and
    `--count` on the command line win; a run stops at the first limit it reaches.
    """

    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="Stream name, lowercase letters, digits, '-' and '_'.")
    description: str = ""
    environment: str | None = Field(
        None, description="Only `lab-default` (the built-in environment) is available."
    )
    sources: list[StreamSource] = Field(min_length=1)
    rate: str | None = Field(
        None, description="Events per second, e.g. 500/s, 30000/m or 200 (a number is per second)."
    )
    pattern: Literal["steady", "burst", "diurnal"] | None = Field(
        None,
        description="Rate pattern around `rate`: steady (default), burst (5x for 10 s every "
        "minute) or diurnal (24 h sine, `rate` is the mean). Needs a rate.",
    )
    duration: str | None = Field(
        None, description="How long a realtime run lasts, e.g. 30s, 30m, 2h. Needs a rate."
    )
    edge_cases: float | None = Field(
        None, description="Percent of events that carry an edge-case value, e.g. 2%."
    )
    seed: int | None = Field(None, description="Default seed; `--seed` wins.")

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not NAME_RE.match(value):
            raise ValueError("id must be lowercase letters, digits, '-' or '_' (1-64 chars)")
        return value

    @field_validator("rate", "duration", mode="before")
    @classmethod
    def _text(cls, value: Any) -> Any:
        return None if value is None else str(value)

    @field_validator("rate")
    @classmethod
    def _rate(cls, value: str | None) -> str | None:
        if value is not None:
            parse_rate(value)
        return value

    @field_validator("duration")
    @classmethod
    def _duration(cls, value: str | None) -> str | None:
        if value is not None:
            parse_duration(value)
        return value

    @field_validator("edge_cases", mode="before")
    @classmethod
    def _percent(cls, value: Any) -> Any:
        return None if value is None else parse_percent(value)

    @model_validator(mode="after")
    def _paced(self) -> Stream:
        if self.rate is None and (self.pattern is not None or self.duration is not None):
            raise ValueError("pattern and duration need a rate")
        return self

    @model_validator(mode="after")
    def _unique_sources(self) -> Stream:
        seen: set[tuple[str, str | None]] = set()
        for source in self.sources:
            key = (source.profile, source.device)
            if key in seen:
                raise ValueError(
                    f"source '{source.profile}'"
                    + (f" on device '{source.device}'" if source.device else "")
                    + " appears twice; merge the weights"
                )
            seen.add(key)
        return self
