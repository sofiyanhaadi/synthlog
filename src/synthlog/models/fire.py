"""Result model of the fire service."""

from __future__ import annotations

from pydantic import BaseModel


class FireResult(BaseModel):
    run_id: str
    run_dir: str
    events: int
    by_event_type: dict[str, int]
    sink: str  # "-", "file:<absolute dir>" or the syslog URI
    target_name: str | None = None  # the `@name` given to --out, if any
    outputs: list[str]  # files written, or ["-"]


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


class DryRunResult(BaseModel):
    plan: FirePlan
    samples: list[str]
