"""Result model of `synthlog run`."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class RunResult(BaseModel):
    """What a scenario run wrote and sent."""

    run_id: str
    run_dir: str = Field(description="The bundle folder under runs/.")
    mode: str
    scenario: str = Field(description="Scenario id.")
    seed: int
    events: int = Field(description="Log lines rendered (one manifest line each).")
    by_device: dict[str, int]
    by_step: dict[str, int]
    sink: str = Field(description="`file:<dir>`, `-` or the sink URI.")
    target_name: str | None = None
    outputs: list[str] = Field(default_factory=list, description="Files the sink wrote.")
    background_events: int = Field(0, description="Log events of background noise (all devices).")
    background_skipped: int = Field(
        0, description="Background items skipped (an activity type that is not generated)."
    )
    interrupted: bool = False
    status: str = Field("completed", description="completed, interrupted or failed.")
    speed: float | None = Field(None, description="Realtime only: the speed factor.")
    t0: str | None = Field(None, description="Realtime only: the wall-clock origin (UTC).")
    realtime: dict[str, Any] | None = Field(
        None,
        description="Realtime only: events_sent and lateness (max, mean, p99, late_over_1s).",
    )
    synthetic: dict[str, Any] | None = None
    warnings: list[str] = Field(default_factory=list)


class RunDryRun(BaseModel):
    """What a real `run` would do, rendered but neither written nor sent."""

    dry_run: bool = True
    scenario: str = Field(description="Scenario id.")
    environment: str = Field(description="Environment id.")
    mode: str
    seed: int
    speed: float | None = Field(None, description="Realtime only: the speed factor.")
    t0: str | None = Field(None, description="Realtime only: the projected origin (UTC).")
    wall_duration_seconds: float | None = Field(
        None, description="Realtime only: how long the run would take on the wall clock."
    )
    wall_duration: str | None = Field(None, description="The same, as text (`7 min 12 s`).")
    target: str = Field(description="`file:logs` (the run bundle), `-` or the sink URI.")
    target_name: str | None = None
    events: int
    by_device: dict[str, int]
    by_label: dict[str, int] = Field(description="attack, benign and background line counts.")
    warnings: list[str] = Field(default_factory=list)
    samples: dict[str, list[str]] = Field(description="The first lines per device.")
