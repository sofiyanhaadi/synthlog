"""Run bundle (SPEC 4.4.6): the folder a scenario run writes under `runs/`.

    runs/<scenario-id>-<start UTC>/
        logs/<device>.log        when the sink is a file sink (the default of backfill)
        manifest.jsonl           one line per log line: what it is, which step, label, MITRE
        GROUND_TRUTH.md          the run in words (scenario.ground_truth); no run time in it
        scenario.resolved.yaml   the scenario and the environment it ran against
        run.json                 seed, profile versions and hashes, counts, warnings

A realtime run adds `lateness_ms` to every manifest line and `speed`, `t0` and a `realtime` block
to run.json; its `timestamp` is the scheduled wall time. `status` is `completed`, `interrupted`
or `failed`.

The manifest never goes to a SIEM sink; only the log lines do. Every file is the same for two runs
with the same scenario and seed, except `run_at` (and `run_id`, the folder name) in run.json.
"""

from __future__ import annotations

import json
from datetime import UTC
from pathlib import Path
from typing import Any, TextIO

import yaml

from synthlog.errors import InputError
from synthlog.models.environment import EnvironmentFile
from synthlog.scenario.realtime import Schedule
from synthlog.scenario.schema import Scenario


def new_bundle_dir(runs: Path, scenario: Scenario, schedule: Schedule | None = None) -> Path:
    """`runs/<id>-<start as UTC %Y%m%dT%H%M%SZ>`, with `-2`, `-3` ... when it exists.

    A realtime run names the folder after its own `t0` instead of the scenario's `start`.
    """
    start = scenario.start if schedule is None else schedule.t0
    base = f"{scenario.id}-{start.astimezone(UTC):%Y%m%dT%H%M%SZ}"
    runs.mkdir(parents=True, exist_ok=True)
    for n in range(1, 10_000):
        folder = runs / (base if n == 1 else f"{base}-{n}")
        try:
            folder.mkdir()
        except FileExistsError:
            continue
        return folder
    raise InputError(f"cannot create a run folder in {runs}")


class ManifestWriter:
    """Appends one JSON object per line to `manifest.jsonl`."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._file: TextIO = path.open("w", encoding="utf-8", newline="\n")

    def write(self, entry: dict[str, Any]) -> None:
        self._file.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def close(self) -> None:
        self._file.close()


def write_resolved(path: Path, scenario: Scenario, environment: EnvironmentFile, seed: int) -> None:
    """`scenario.resolved.yaml`: the scenario (with the seed it ran with) and its environment."""
    document = {
        "scenario": {
            **scenario.model_dump(mode="json", by_alias=True, exclude_none=True),
            "seed": seed,
        },
        "environment": environment.model_dump(mode="json", exclude_none=True),
    }
    text = yaml.safe_dump(document, sort_keys=False, allow_unicode=True, width=100)
    path.write_text(text, encoding="utf-8", newline="\n")


def write_run_json(path: Path, record: dict[str, Any]) -> None:
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n")
