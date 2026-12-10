"""SC #13 (plan Task 25): a complete bundle, red herrings labelled `benign`, and two runs with the
same scenario and seed giving the same bytes in every file but the run time."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from synthlog.cli.main import app

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
LIBRARY = ROOT / "profiles"
RUN_ID = "log4shell-dmz-20261130T070000Z"
runner = CliRunner()


def _copy(folder: Path) -> Path:
    shutil.copytree(EXAMPLE, folder, ignore=shutil.ignore_patterns("runs"))
    return folder


def _synthetic_override(ws: Path) -> None:
    """A workspace override of the FortiGate IPS profile whose Log4Shell entry is synthetic."""
    text = (LIBRARY / "fortinet" / "fortigate" / "utm_ips.yaml").read_text(encoding="utf-8")
    override = text.replace(
        "      verified: true\n      source: synthlog:samples/fortinet_fortigate/log/"
        "utm-ips-log4shell.log\n",
        "      verified: false\n      synthetic: true\n      source: synthetic\n",
        1,
    )
    assert override != text
    target = ws / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(override, encoding="utf-8")


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    folder = _copy(tmp_path / "ws")
    _synthetic_override(folder)
    return folder


def run_cli(ws: Path, *args: str) -> Any:
    result = runner.invoke(
        app, ["--workspace", str(ws), "run", "log4shell-dmz", "--allow-draft", *args]
    )
    assert result.exit_code == 0, result.output
    return result


def digests(bundle: Path) -> dict[str, str]:
    """sha256 of every file of the bundle; run.json without the two per-run values."""
    out: dict[str, str] = {}
    for path in sorted(p for p in bundle.rglob("*") if p.is_file()):
        data = path.read_bytes()
        name = path.relative_to(bundle).as_posix()
        if name == "run.json":
            record = json.loads(data)
            record.pop("run_at")
            record.pop("run_id")  # the folder name; a second run in a workspace ends in -2
            data = json.dumps(record, indent=2, sort_keys=True).encode("utf-8")
        out[name] = hashlib.sha256(data).hexdigest()
    return out


def manifest_of(bundle: Path) -> list[dict[str, Any]]:
    text = (bundle / "manifest.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


def test_two_runs_with_the_same_seed_give_identical_files(ws):
    run_cli(ws)
    run_cli(ws)
    first, second = ws / "runs" / RUN_ID, ws / "runs" / f"{RUN_ID}-2"
    a, b = digests(first), digests(second)
    assert set(a) == set(b)
    assert {
        "GROUND_TRUTH.md",
        "manifest.jsonl",
        "run.json",
        "scenario.resolved.yaml",
        "logs/fgt-dc-01.log",
        "logs/pa-dc.log",
        "logs/FIN-LT-0231.windows_security.log",
        "logs/FIN-LT-0231.sysmon.log",
        "logs/FIN-LT-0231.vision_one.log",
    } == set(a)
    assert a == b
    run_a = json.loads((first / "run.json").read_text(encoding="utf-8"))
    run_b = json.loads((second / "run.json").read_text(encoding="utf-8"))
    assert run_a["run_at"] and run_b["run_at"] and run_a["run_id"] != run_b["run_id"]


def test_another_seed_changes_the_background_but_not_the_attack_schedule(ws):
    run_cli(ws)
    run_cli(ws, "--seed", "7")
    first, second = ws / "runs" / RUN_ID, ws / "runs" / f"{RUN_ID}-2"
    assert digests(first)["logs/fgt-dc-01.log"] != digests(second)["logs/fgt-dc-01.log"]
    times = [m["timestamp"] for m in manifest_of(first) if m["step"] == "s1-exploit"]
    assert times == [m["timestamp"] for m in manifest_of(second) if m["step"] == "s1-exploit"]


def test_hash_randomization_does_not_change_the_bundle(tmp_path):
    """Dict and set order must not leak into the files: two interpreters, two hash seeds."""
    folders = []
    for seed in ("1", "2"):
        folder = _copy(tmp_path / f"hash{seed}")
        _synthetic_override(folder)
        env = {**os.environ, "PYTHONHASHSEED": seed}
        done = subprocess.run(
            [
                sys.executable,
                "-c",
                "from synthlog.cli.main import app; app()",
                "--workspace",
                str(folder),
                "run",
                "log4shell-dmz",
                "--allow-draft",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 0, done.stdout + done.stderr
        folders.append(folder / "runs" / RUN_ID)
    assert digests(folders[0]) == digests(folders[1])


def test_red_herring_lines_are_all_benign_and_steps_keep_their_labels(ws):
    run_cli(ws)
    manifest = manifest_of(ws / "runs" / RUN_ID)
    herring = [m for m in manifest if m["step"] == "rh-1"]
    assert len(herring) == 3 and {m["label"] for m in herring} == {"benign"}
    assert {m["label"] for m in manifest if m["step"] in ("s1-exploit", "s2-macro-powershell")} == {
        "attack"
    }
    assert {m["label"] for m in manifest if m["step"] is None} == {"background"}
    assert {m["label"] for m in manifest} == {"attack", "benign", "background"}
    expect = [m["expect"] for m in manifest if m["step"] == "s2-macro-powershell"]
    assert len(expect) == 2 and all(e == expect[0] and e for e in expect)  # on each of its lines


def test_ground_truth_lists_steps_red_herrings_background_and_synthetic_entries(ws):
    run_cli(ws)
    bundle = ws / "runs" / RUN_ID
    text = (bundle / "GROUND_TRUTH.md").read_text(encoding="utf-8")
    manifest = manifest_of(bundle)
    for heading in (
        "## Scenario",
        "## Timeline",
        "## Red herrings",
        "## Detection alerts",
        "## Background",
        "## Synthetic signatures",
        "## Warnings",
    ):
        assert heading in text
    assert "`log4shell-dmz`" in text and "`examplecorp`" in text and "Seed: 42" in text
    assert "2026-11-30 07:00:00Z (2026-11-30 14:00:00 +0700, Asia/Jakarta)" in text
    # steps, with MITRE, observing devices, event ids and expect
    exploit = next(line for line in text.splitlines() if "`s1-exploit`" in line)
    ids = [m["id"] for m in manifest if m["step"] == "s1-exploit"]
    assert "attack" in exploit and "T1190" in exploit and "CVE-2021-44228" in exploit
    assert "fgt-dc-01, pa-dc" in exploit and f"{ids[0]} to {ids[-1]} (2 lines)" in exploit
    macro = next(line for line in text.splitlines() if "`s2-macro-powershell`" in line)
    assert "T1059.001, T1027" in macro and "wazuh rule <rule-id>" in macro
    # red herring with its note, labelled benign
    herring = next(line for line in text.splitlines() if "`rh-1`" in line and "benign" in line)
    assert "auth.logon failure of finance.user01 on FIN-LT-0231 x3" in herring
    assert "Mistyped password after the lock screen, not an attack" in text
    # the detection alert and its event
    alert = next(m for m in manifest if m["observer"] == "FIN-LT-0231/vision_one")
    assert f"| {alert['id']} | `s2-macro-powershell` |" in text
    # background: requested, expected and measured
    assert "| 0 | net.connection | steady | 20/min | 2400.0 | 2400 | 20.000/min |" in text
    assert "| 1 | auth.logon | steady | 2/min | 240.0 | 240 | 2.000/min |" in text
    # the synthetic entry, with a sentence that a missing alert is not a miss
    fortigate = next(
        m for m in manifest if m["step"] == "s1-exploit" and m["device"] == "fgt-dc-01"
    )
    assert fortigate["synthetic"]
    section = text.split("## Synthetic signatures")[1].split("## Warnings")[0]
    assert "fortinet.fortigate.utm_ips, pool `ips_signatures`" in section
    assert fortigate["id"] in section
    assert "will not fire" in section and "not a miss" in section
    # no run time and no payload strings
    assert "run_at" not in text and "Generated" not in text
    lowered = text.lower()
    assert "jndi" not in lowered and "-enc" not in lowered and "base64" not in lowered
    assert "Mozilla" not in text and "/api/v1/login" not in text


def test_ground_truth_without_synthetic_entries_says_so(tmp_path):
    folder = _copy(tmp_path / "plain")
    run_cli(folder)
    text = (folder / "runs" / RUN_ID / "GROUND_TRUTH.md").read_text(encoding="utf-8")
    assert "No event used a synthetic pool entry." in text
