"""`synthlog fire`: output, determinism, sinks, run record and error handling."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app

FIXTURE = (
    Path(__file__).parents[1] / "fixtures" / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
)
PID = "fortinet.fortigate.utm_ips"
START = "2026-11-30T07:00:00Z"
runner = CliRunner()


@pytest.fixture
def library(tmp_path, synthlog_home) -> Path:
    lib = tmp_path / "lib"
    target = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    shutil.copy(FIXTURE, target)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


def fire(*args: str):
    return runner.invoke(app, ["fire", PID, "--start", START, *args])


def test_stdout_lines_and_stderr_summary(library):
    result = fire("--count", "5", "--seed", "7")
    assert result.exit_code == 0, result.stderr
    lines = result.stdout.splitlines()
    assert len(lines) == 5
    assert all(line.startswith("<185>date=2026-11-30 time=07:0") for line in lines)
    assert "events: 5" in result.stderr
    assert "events:" not in result.stdout


def test_stdout_json_summary_goes_to_stderr(library):
    result = fire("--count", "2", "--json")
    assert result.exit_code == 0
    assert len(result.stdout.splitlines()) == 2
    envelope = json.loads(result.stderr)
    assert envelope["ok"] and envelope["data"]["events"] == 2


def test_same_seed_is_byte_identical_and_other_seed_differs(library):
    a = fire("--count", "20", "--seed", "3")
    b = fire("--count", "20", "--seed", "3")
    c = fire("--count", "20", "--seed", "4")
    assert a.stdout_bytes == b.stdout_bytes
    assert a.stdout_bytes != c.stdout_bytes
    assert b"\r" not in a.stdout_bytes


def test_events_follow_interval(library):
    result = fire("--count", "3", "--interval", "60")
    times = [line.split("time=")[1].split()[0] for line in result.stdout.splitlines()]
    assert [t[:5] for t in times] == ["07:00", "07:01", "07:02"]


def test_file_sink_writes_per_device_file_and_run_json(library, synthlog_home):
    result = fire("--count", "4", "--seed", "7", "--out", "file:out", "--json")
    assert result.exit_code == 0, result.stdout
    envelope = json.loads(result.stdout)
    data = envelope["data"]
    workspace = Path(envelope["workspace"]["path"])
    log = workspace / "out" / "fgt-lab-01.log"
    assert data["outputs"] == [str(log)]
    assert len(log.read_bytes().split(b"\n")) == 5  # four lines plus the trailing newline
    fire("--count", "2", "--seed", "7", "--out", "file:out")
    assert len(log.read_text(encoding="utf-8").splitlines()) == 6  # appended

    record = json.loads((Path(data["run_dir"]) / "run.json").read_text(encoding="utf-8"))
    assert record["kind"] == "fire"
    assert record["run_id"] == data["run_id"] == Path(data["run_dir"]).name
    assert record["seed"] == 7 and record["count"] == 4 and record["interval"] == 1.0
    assert record["start"].startswith("2026-11-30T07:00:00")
    assert record["profile"]["id"] == PID
    assert record["profile"]["revision"] == 1
    assert len(record["profile"]["sha256"]) == 64
    assert record["profile"]["source"] == "library"
    assert record["sink"]["type"] == "file"
    assert record["devices"][0]["id"] == "fgt-lab-01"
    assert record["devices"][0]["hostname"] == "FGT-LAB-01"
    assert record["devices"][0]["source_ip"].startswith("192.0.2.")
    assert record["counts"] == {
        "total": 4,
        "by_device": {"fgt-lab-01": 4},
        "by_event_type": {"utm_ips_signature": 4},
    }
    assert record["errors"] == []


def test_same_second_runs_get_distinct_folders(library):
    first = json.loads(fire("--count", "1", "--out", "file:o", "--json").stdout)["data"]
    second = json.loads(fire("--count", "1", "--out", "file:o", "--json").stdout)["data"]
    assert first["run_dir"] != second["run_dir"]


def test_absolute_out_folder(library, tmp_path):
    target = tmp_path / "elsewhere"
    result = fire("--count", "1", "--out", f"file:{target}")
    assert result.exit_code == 0
    assert (target / "fgt-lab-01.log").is_file()


def test_draft_profile_needs_allow_draft(library):
    path = library / "fortinet" / "fortigate" / "utm_ips.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["status"] = "draft"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    result = fire("--count", "1")
    assert result.exit_code == 2
    assert "draft" in result.stderr and "--allow-draft" in result.stderr
    assert result.stdout == ""
    assert fire("--count", "1", "--allow-draft").exit_code == 0


def test_unknown_profile_exits_2(library):
    result = runner.invoke(app, ["fire", "no.such.profile", "--count", "1"])
    assert result.exit_code == 2
    assert "unknown profile" in result.stderr


@pytest.mark.parametrize(
    "args",
    [
        ["--out", "tcp://x"],
        ["--representation", "nope"],
        ["--start", "yesterday"],
        ["--count", "0"],
        ["--interval", "-1"],
    ],
)
def test_bad_input_exits_2(library, args):
    argv = ["fire", PID, "--count", "1", "--start", START]
    result = runner.invoke(
        app, argv + args if args[0] != "--start" else ["fire", PID, "--count", "1", *args]
    )
    assert result.exit_code == 2


def test_json_error_goes_to_stderr_when_out_is_stdout(library):
    result = runner.invoke(app, ["fire", "no.such.profile", "--count", "1", "--json"])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert json.loads(result.stderr)["error"]["code"] == 2
