"""Result models of the replay service."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from synthlog.models.fire import PlanPacing, PlanProfile
from synthlog.models.identity import IdentityPlan


class ReplayResult(BaseModel):
    run_id: str
    run_dir: str
    events: int  # lines sent
    lines: int  # lines in the source
    loops: int  # passes over the source that were started
    not_retimed: int  # lines sent unchanged because their time could not be moved
    source: str  # the file or sample ref that was replayed
    profile: str | None = None
    retime: dict[str, Any]  # mode, target and the shift that was applied
    sink: str
    target_name: str | None = None
    outputs: list[str]
    interrupted: bool = False
    pacing: dict[str, Any] | None = None  # realtime runs: EPS summary and lag (from run.json)
    identity: str = "default"
    warnings: list[str] = Field(default_factory=list)


class ReplayPlan(BaseModel):
    """What a real `replay` would do, resolved and validated, without doing it."""

    target: str
    target_name: str | None
    source: str
    lines: int
    profile: PlanProfile | None = None
    representation: str | None = None
    retime: dict[str, Any]
    loop: bool
    count: int | None  # lines to send, when limited
    not_retimed: int  # lines of the source that cannot be retimed
    pacing: PlanPacing | None = None
    identity: IdentityPlan = Field(default_factory=lambda: IdentityPlan(mode="default"))


class ReplayDryRunResult(BaseModel):
    plan: ReplayPlan
    samples: list[str]
