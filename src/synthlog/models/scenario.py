"""Result models of `scenario check`."""

from __future__ import annotations

from pydantic import BaseModel, Field


class ScenarioIssue(BaseModel):
    """One problem, reported in the error data of a failed check."""

    path: str | None = Field(None, description="Dotted field path, e.g. steps.0.at.")
    message: str


class ScenarioCounts(BaseModel):
    steps: int = 0
    red_herrings: int = 0
    background: int = 0
    activities: int = 0


class RoutingRow(BaseModel):
    """One log line an activity produces (one row without observer if nobody records it)."""

    id: str = Field(description="Step or red herring id.")
    label: str = Field("attack", description="`attack` for steps, `benign` for red herrings.")
    index: int = Field(description="Position in the step's `activities`.")
    type: str = Field(description="Activity type, e.g. net.exploit.")
    count: int = 1
    observer: str | None = Field(None, description="Device id, or host/agent.")
    profile: str | None = None
    event_type: str | None = None
    outcome: str | None = None


class BackgroundRow(BaseModel):
    """One background item: what its rate asks for and who records it."""

    item: int = Field(description="Position in the scenario's `background` list.")
    activity: str
    pattern: str
    rate: str
    expected_events: int = Field(description="The rate integrated over the scenario's duration.")
    observers: list[str] = Field(default_factory=list, description="`observer (profile)`.")
    skipped: bool = Field(False, description="An activity type that is not generated.")


class ScenarioCheckResult(BaseModel):
    """Result of `scenario check`."""

    ok: bool = True
    id: str
    source: str = Field(description="Scenario file path.")
    environment: str = Field(description="Environment file the scenario was checked against.")
    start: str
    duration: str
    counts: ScenarioCounts
    routing: list[RoutingRow] = Field(default_factory=list)
    background: list[BackgroundRow] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
