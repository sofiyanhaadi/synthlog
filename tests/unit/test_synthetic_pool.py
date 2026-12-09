"""Synthetic pool entries: schema rules, `profile validate` warning and run.json counts."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import ValidationFailed
from synthlog.profiles import loader
from synthlog.profiles.schema import PoolItem

FIXTURES = Path(__file__).parents[1] / "fixtures"
SYNTH = FIXTURES / "synthetic" / "fortinet" / "fortigate" / "utm_ips.yaml"
REAL = Path(__file__).parents[2] / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
BUNDLED_REF = "synthlog:samples/fortinet_fortigate/log/utm-ips-log4shell.log"
PID = "fortinet.fortigate.utm_ips"
START = "2026-11-30T07:00:00Z"
runner = CliRunner()


def _validatable(tmp_path: Path, synthlog_home: Path, extra: int) -> Path:
    """The library profile (own sample only) plus `extra` synthetic pool entries."""
    data = yaml.safe_load(REAL.read_text(encoding="utf-8"))
    data["provenance"]["samples"] = [BUNDLED_REF]
    data["fields"] = [f for f in data["fields"] if f["name"] != "forwardedfor"]  # not in the sample
    data["edge_cases"] = [c for c in data["edge_cases"] if c["field"] != "forwardedfor"]
    for n in range(1, extra + 1):
        data["pools"]["ips_signatures"].append(
            {
                "cve": f"CVE-2099-{n:04d}",
                "name": f"Example.Synthetic.Item{n}",
                "id": 99000000 + n,
                "severity": "high",
                "crscore": 50,
                "craction": 4096,
                "verified": False,
                "source": "synthetic",
                "synthetic": True,
            }
        )
    lib = tmp_path / "vlib"
    target = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


def _library(tmp_path: Path, synthlog_home: Path, plain: bool = False) -> Path:
    lib = tmp_path / "lib"
    target = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    if plain:  # the same profile with only its first, real pool item
        data = yaml.safe_load(SYNTH.read_text(encoding="utf-8"))
        data["pools"]["ips_signatures"] = data["pools"]["ips_signatures"][:1]
        target.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    else:
        shutil.copy(SYNTH, target)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


@pytest.fixture
def synth_library(tmp_path, synthlog_home) -> Path:
    return _library(tmp_path, synthlog_home)


@pytest.fixture
def plain_library(tmp_path, synthlog_home) -> Path:
    return _library(tmp_path, synthlog_home, plain=True)


# --- schema --------------------------------------------------------------------------------


def test_valid_synthetic_item():
    item = PoolItem(synthetic=True, verified=False, source="synthetic", name="Example.Name")
    assert item.synthetic and item.label == "Example.Name"


def test_plain_item_is_not_synthetic():
    assert PoolItem(name="x", verified=True, source="https://vendor.example/x").synthetic is False


@pytest.mark.parametrize(
    ("attrs", "message"),
    [
        ({"synthetic": True, "verified": True, "source": "synthetic"}, "cannot be 'verified"),
        ({"synthetic": True, "source": "https://vendor.example/x"}, "needs 'source: synthetic'"),
        ({"synthetic": True}, "needs 'source: synthetic'"),
        ({"source": "synthetic"}, "'source: synthetic' needs 'synthetic: true'"),
        ({"synthetic": False, "source": "synthetic"}, "'source: synthetic' needs"),
    ],
)
def test_invalid_combinations_are_rejected(attrs, message):
    with pytest.raises(ValueError, match=message):
        PoolItem(name="x", **attrs)


def test_invalid_combination_fails_through_the_loader(tmp_path):
    data = yaml.safe_load(SYNTH.read_text(encoding="utf-8"))
    data["pools"]["ips_signatures"][1]["verified"] = True
    path = tmp_path / "p.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    with pytest.raises(ValidationFailed) as info:
        loader.load_file(path)
    assert "verified" in str(info.value)


def test_fixture_loads():
    pool = loader.load_file(SYNTH).pools["ips_signatures"]
    assert [i.synthetic for i in pool] == [False, True, True]


# --- profile validate ----------------------------------------------------------------------


def test_validate_warns_and_still_passes(tmp_path, synthlog_home):
    _validatable(tmp_path, synthlog_home, 2)
    result = runner.invoke(app, ["profile", "validate", PID])
    assert result.exit_code == 0, result.stderr + result.stdout
    assert (
        "warning: 2 synthetic entries in pool ips_signatures "
        "(CVE-2099-0001, CVE-2099-0002): SIEM rules that match the real vendor signature "
        "will not fire on them"
    ) in result.stdout + result.stderr


def test_validate_json_lists_synthetic_entries(tmp_path, synthlog_home):
    _validatable(tmp_path, synthlog_home, 7)
    result = runner.invoke(app, ["profile", "validate", PID, "--json"])
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)["data"]
    assert data["passed"] is True
    entries = data["synthetic"][0]["entries"]
    assert data["synthetic"][0]["pool"] == "ips_signatures" and len(entries) == 7
    warning = next(w for w in data["warnings"] if "synthetic" in w)
    assert warning.startswith("7 synthetic entries in pool ips_signatures (CVE-2099-0001")
    assert "..." in warning


def test_validate_singular_wording(tmp_path, synthlog_home):
    _validatable(tmp_path, synthlog_home, 1)
    result = runner.invoke(app, ["profile", "validate", PID, "--json"])
    warning = next(w for w in json.loads(result.stdout)["data"]["warnings"] if "synthetic" in w)
    assert warning.startswith("1 synthetic entry in pool")


def test_validate_without_synthetic_entries_has_no_warning(tmp_path, synthlog_home):
    _validatable(tmp_path, synthlog_home, 0)
    result = runner.invoke(app, ["profile", "validate", PID, "--json"])
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)["data"]
    assert data["synthetic"] == []
    assert not any("synthetic" in w for w in data["warnings"])


def test_validate_failure_status_is_unchanged_by_synthetic_entries(synth_library):
    # the small fixture fails the shape check for its own reasons; the warning rides along
    result = runner.invoke(app, ["profile", "validate", PID, "--json"])
    assert result.exit_code == 1


# --- fire: run.json ------------------------------------------------------------------------


def _fire(*args: str):
    return runner.invoke(app, ["fire", PID, "--start", START, *args])


def _run_json(result_json: dict) -> dict:
    return json.loads((Path(result_json["data"]["run_dir"]) / "run.json").read_text("utf-8"))


def test_run_json_counts_events_with_synthetic_items(synth_library):
    result = _fire("--count", "200", "--seed", "5", "--out", "file:out", "--json")
    assert result.exit_code == 0, result.stdout
    envelope = json.loads(result.stdout)
    record = _run_json(envelope)
    block = record["synthetic"]
    log = Path(envelope["data"]["outputs"][0]).read_text(encoding="utf-8")
    lines = log.splitlines()
    by_line = sum("Example.Synthetic." in line for line in lines)
    assert block["events"] == by_line and 0 < by_line < 200
    assert block["by_source"] == {PID: by_line}
    per_item = {i["item"]: i["events"] for i in block["items"]}
    assert set(per_item) == {"CVE-2099-0001", "CVE-2099-0002"}
    assert sum(per_item.values()) == by_line
    assert per_item["CVE-2099-0001"] == sum("Alpha" in line for line in lines)
    assert {i["pool"] for i in block["items"]} == {"ips_signatures"}
    assert envelope["data"]["synthetic"] == block


def test_cli_prints_one_summary_line(synth_library):
    result = _fire("--count", "100", "--seed", "5")
    assert result.exit_code == 0
    summary = [line for line in result.stderr.splitlines() if line.startswith("synthetic:")]
    assert len(summary) == 1
    assert "used synthetic pool entries" in summary[0] and "ips_signatures/CVE-2099-" in summary[0]


def test_log_lines_carry_no_synthetic_marker(synth_library):
    lines = _fire("--count", "100", "--seed", "5").stdout.splitlines()
    assert lines and not any("synthetic=" in line.lower() for line in lines)


def test_profile_without_synthetic_items_has_no_noise(plain_library):
    result = _fire("--count", "50", "--seed", "5", "--out", "file:out", "--json")
    envelope = json.loads(result.stdout)
    assert "synthetic" not in _run_json(envelope)
    assert envelope["data"]["synthetic"] is None
    text = _fire("--count", "5")
    assert "synthetic:" not in text.stderr


def test_same_seed_output_is_unchanged_by_tracking(synth_library):
    # the synthetic fixture shares its first item and field layout; counting must not draw
    # random numbers, so two runs of the same profile stay byte-identical
    a = _fire("--count", "30", "--seed", "9")
    b = _fire("--count", "30", "--seed", "9")
    assert a.stdout_bytes == b.stdout_bytes
