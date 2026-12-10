"""`synthlog run --dry-run`: the plan and sample lines, with nothing written or sent."""

from __future__ import annotations

import json
import shutil
import socket
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from synthlog.cli.main import app

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
runner = CliRunner()


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    folder = tmp_path / "ws"
    shutil.copytree(EXAMPLE, folder, ignore=shutil.ignore_patterns("runs"))
    return folder


def run_cli(ws: Path, *args: str) -> Any:
    return runner.invoke(app, ["--workspace", str(ws), "run", "log4shell-dmz", *args])


def data_of(result: Any) -> dict[str, Any]:
    assert result.exit_code == 0, result.output
    return json.loads(result.output)["data"]


@pytest.fixture
def no_sockets(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("a socket was used")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)


def test_backfill_dry_run_writes_nothing_and_matches_a_real_run(ws):
    dry = data_of(run_cli(ws, "--dry-run", "--json"))
    assert not (ws / "runs").exists()
    assert dry["dry_run"] is True and dry["mode"] == "backfill" and dry["t0"] is None
    assert dry["target"] == "file:logs"
    real = data_of(run_cli(ws, "--json"))
    assert dry["events"] == real["events"]
    assert dry["by_device"] == real["by_device"]
    manifest = (Path(real["run_dir"]) / "manifest.jsonl").read_text(encoding="utf-8")
    labels: dict[str, int] = {}
    for line in manifest.splitlines():
        label = json.loads(line)["label"]
        labels[label] = labels.get(label, 0) + 1
    assert dry["by_label"] == dict(sorted(labels.items()))
    assert set(dry["by_label"]) <= {"attack", "benign", "background"}


def test_sample_lines_are_the_first_lines_per_device_and_capped(ws):
    one = data_of(run_cli(ws, "--dry-run", "--samples", "1", "--json"))
    default = data_of(run_cli(ws, "--dry-run", "--json"))
    assert set(one["samples"]) == set(default["samples"]) == set(default["by_device"])
    assert all(len(v) == 1 for v in one["samples"].values())
    assert all(1 <= len(v) <= 3 for v in default["samples"].values())
    for device, lines in default["samples"].items():
        assert lines[0] == one["samples"][device][0]
    real = data_of(run_cli(ws, "--json"))
    log = Path(real["run_dir"]) / "logs" / "fgt-dc-01.log"
    first = log.read_text(encoding="utf-8").splitlines()[:3]
    assert default["samples"]["fgt-dc-01"] == first
    none = data_of(run_cli(ws, "--dry-run", "--samples", "0", "--json"))
    assert none["samples"] == {}


def test_seed_changes_the_samples_and_dry_run_is_repeatable(ws):
    a = data_of(run_cli(ws, "--dry-run", "--json"))
    assert a == data_of(run_cli(ws, "--dry-run", "--json"))
    b = data_of(run_cli(ws, "--dry-run", "--seed", "7", "--json"))
    assert b["seed"] == 7 and b["samples"] != a["samples"]


def test_realtime_dry_run_projects_t0_and_duration_and_writes_nothing(ws):
    out = data_of(run_cli(ws, "--dry-run", "--mode", "realtime", "--speed", "10x", "--json"))
    assert not (ws / "runs").exists()
    assert out["mode"] == "realtime" and out["speed"] == 10
    assert out["t0"].endswith("Z") and out["wall_duration_seconds"] > 0
    assert out["wall_duration"]
    backfill = data_of(run_cli(ws, "--dry-run", "--json"))
    assert out["events"] == backfill["events"]
    text = run_cli(ws, "--dry-run", "--mode", "realtime", "--speed", "10x").output
    assert "wall duration:" in text and "t0:" in text


def test_dry_run_does_not_contact_the_out_target(ws, no_sockets):
    out = "syslog://127.0.0.1:9?proto=udp"
    result = run_cli(ws, "--dry-run", "--out", out, "--json")
    data = data_of(result)
    assert data["target"].startswith("syslog://127.0.0.1:9")
    assert not (ws / "runs").exists()


def test_invalid_out_spec_still_fails_with_exit_2(ws):
    result = run_cli(ws, "--dry-run", "--out", "nonsense://x")
    assert result.exit_code == 2
    assert not (ws / "runs").exists()


def test_other_errors_keep_the_run_exit_codes(ws):
    assert run_cli(ws, "--dry-run", "--speed", "2x").exit_code == 2  # speed needs realtime
    missing = runner.invoke(app, ["--workspace", str(ws), "run", "nope", "--dry-run"])
    assert missing.exit_code == 2


def test_text_output_lists_plan_counts_and_samples(ws):
    text = run_cli(ws, "--dry-run").output
    assert "dry run: nothing was sent or written" in text
    assert "scenario: log4shell-dmz" in text and "events: 2647" in text
    assert "labels: " in text and "samples fgt-dc-01 (3):" in text
