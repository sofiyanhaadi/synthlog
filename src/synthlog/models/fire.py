"""Result model of the fire service."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from synthlog.models.identity import IdentityPlan


def synthetic_summary(block: dict[str, Any]) -> str:
    """One line for the CLI: how many events, and the items drawn most."""
    pairs: dict[str, int] = {}
    for entry in block["items"]:
        name = f"{entry['pool']}/{entry['item']}"
        pairs[name] = pairs.get(name, 0) + entry["events"]
    top = sorted(pairs.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    more = ", ..." if len(pairs) > len(top) else ""
    shown = ", ".join(f"{name} x{n}" for name, n in top)
    return (
        f"synthetic: {block['events']} event(s) used synthetic pool entries ({shown}{more}); "
        "SIEM rules for the real signature will not fire on them"
    )


class FireResult(BaseModel):
    run_id: str
    run_dir: str
    events: int
    by_event_type: dict[str, int]
    sink: str  # "-", "file:<absolute dir>" or the syslog URI
    target_name: str | None = None  # the `@name` given to --out, if any
    outputs: list[str]  # files written, or ["-"]
    edge_case_events: int | None = None  # set when --edge-cases was used
    interrupted: bool = False  # stopped with Ctrl+C
    pacing: dict[str, Any] | None = None  # realtime runs: EPS summary and lag (from run.json)
    identity: str = "default"  # sender identity mode: default or bind
    synthetic: dict[str, Any] | None = None  # events that used synthetic pool items (run.json)
    warnings: list[str] = Field(default_factory=list)


class StreamFireResult(FireResult):
    """A stream run. `by_event_type` keys are `<source>:<event type>`."""

    stream: str
    by_source: dict[str, int]


class PlanDevice(BaseModel):
    id: str
    hostname: str
    source_ip: str


class PlanProfile(BaseModel):
    id: str
    revision: int
    status: str
    vendor: str
    product: str
    log_type: str


class PlanPacing(BaseModel):
    """Realtime pacing of a run: events are sent in wall-clock time, stamped with send time."""

    rate: float  # events per second (the base rate of the pattern)
    pattern: str
    duration_seconds: float | None
    events: int  # planned events: the count, or rate x duration, whichever is smaller


class FirePlan(BaseModel):
    """What a real `fire` would do, resolved and validated, without doing it."""

    target: str  # "-", "file:<absolute dir>" or the normalized syslog URI
    target_name: str | None  # the `@name` it came from, if any
    profile: PlanProfile
    representation: str
    devices: list[PlanDevice]
    count: int
    seed: int
    start: str
    interval: float
    event: str | None = None  # the locked event type
    edge_cases: float | None = None  # percent of events with an edge-case value
    pacing: PlanPacing | None = None  # set for a realtime run
    identity: IdentityPlan = Field(default_factory=lambda: IdentityPlan(mode="default"))


class DryRunResult(BaseModel):
    plan: FirePlan
    samples: list[str]


class PlanSource(BaseModel):
    label: str
    profile: PlanProfile
    representation: str
    weight: float
    share: float  # weight as a fraction of the total
    device: str | None = None
    event: str | None = None


class StreamPlan(BaseModel):
    """What a real `fire --stream` would do."""

    target: str
    target_name: str | None
    stream: str
    sources: list[PlanSource]
    devices: list[PlanDevice]
    count: int
    seed: int
    start: str
    interval: float
    edge_cases: float | None = None  # percent
    pacing: PlanPacing | None = None
    identity: IdentityPlan = Field(default_factory=lambda: IdentityPlan(mode="default"))


class StreamDryRunResult(BaseModel):
    plan: StreamPlan
    samples: list[str]
