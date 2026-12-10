"""`workspace show` and the last run time in `workspace list` (SPEC 5.3, plan Task 28)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
REPO_PROFILES = ROOT / "profiles"
IPS = "fortinet.fortigate.utm_ips"
THREAT = "panw.panos.threat"
runner = CliRunner()


def run(*args):
    return runner.invoke(app, list(args))


def jrun(*args):
    result = run(*args, "--json")
    assert result.exit_code == 0, result.output + result.stderr
    return json.loads(result.stdout)["data"]


@pytest.fixture
def library(tmp_path, synthlog_home) -> Path:
    """A temporary copy of the profile library, so tests may edit it."""
    lib = tmp_path / "library"
    shutil.copytree(REPO_PROFILES, lib)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


@pytest.fixture
def ws(tmp_path, library, synthlog_home) -> Path:
    folder = tmp_path / "ws"
    shutil.copytree(EXAMPLE, folder)
    cfg = yaml.safe_load((folder / "synthlog.yaml").read_text())
    cfg["targets"] = {
        "lab": "syslog://127.0.0.1:514?proto=udp",
        "siem": "https://user:secret@127.0.0.1:9/ingest?token_env=SIEM_TOKEN",
    }
    cfg["defaults"] = {"products": {"firewall_ngfw": "fortinet.fortigate"}}
    (folder / "synthlog.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    assert run("workspace", "init", "x", "--path", str(tmp_path / "x")).exit_code == 0
    registry = synthlog_home / "workspaces.yaml"
    entries = yaml.safe_load(registry.read_text())
    entries["examplecorp"] = str(folder.resolve())
    registry.write_text(yaml.safe_dump(entries), encoding="utf-8")
    return folder


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_bytes().decode("utf-8")
    assert old in text
    path.write_bytes(text.replace(old, new, 1).encode("utf-8"))


def test_content_sections(ws):
    data = jrun("-w", "examplecorp", "workspace", "show")
    assert data["name"] == "examplecorp" and data["path"] == str(ws)
    assert data["description"] == "Example workspace: data-center firewalls"
    [env] = data["environments"]
    assert env["file"] == "examplecorp.yaml" and env["id"] == "examplecorp"
    devices = {d["id"]: d for d in env["devices"]}
    assert devices["fgt-dc-01"] == {
        "id": "fgt-dc-01",
        "profile_family": "fortinet.fortigate",
        "source_ip": "10.0.0.11",
    }
    assert devices["pa-dc"]["source_ip"] is None
    hosts = {h["name"]: h for h in env["hosts"]}
    assert hosts["FIN-LT-0231"]["agents"] == ["windows_security", "sysmon", "vision_one"]
    assert {s["id"] for s in data["streams"]} == {"dc-firewalls", "dc-firewalls-realtime"}
    assert data["scenarios"] == [
        {
            "file": "log4shell-dmz.yaml",
            "id": "log4shell-dmz",
            "environment": "examplecorp",
            "error": None,
        }
    ]
    assert data["defaults"] == {"products": {"firewall_ngfw": "fortinet.fortigate"}}
    assert data["targets"]["lab"] == "syslog://127.0.0.1:514?proto=udp"
    assert data["overrides"] == [] and data["profile_changes"] == [] and data["runs"] == []


def test_targets_hide_credentials_but_show_the_token_variable_name(ws, monkeypatch):
    monkeypatch.setenv("SIEM_TOKEN", "super-secret-value")
    result = run("-w", "examplecorp", "workspace", "show", "--json")
    assert "secret" not in result.stdout.replace("token_env", "")
    data = json.loads(result.stdout)["data"]
    assert data["targets"]["siem"] == "https://***@127.0.0.1:9/ingest?token_env=SIEM_TOKEN"
    text = run("-w", "examplecorp", "workspace", "show").stdout
    assert "super-secret-value" not in text and "token_env=SIEM_TOKEN" in text


def test_named_workspace_argument_and_unknown_name(ws):
    data = jrun("workspace", "show", "examplecorp")
    assert data["name"] == "examplecorp"
    assert run("workspace", "show", "nope").exit_code == 2
    assert run("workspace", "show", "examplecorp", "--runs", "-1").exit_code == 2


def test_broken_files_become_error_entries(ws):
    (ws / "environments" / "broken.yaml").write_text("id: [unclosed\n", encoding="utf-8")
    (ws / "environments" / "bad.yaml").write_text("id: e\nsegments: 3\n", encoding="utf-8")
    (ws / "scenarios" / "junk.yaml").write_text("- a\n- b\n", encoding="utf-8")
    (ws / "streams" / "junk.yaml").write_text("{{{\n", encoding="utf-8")
    data = jrun("-w", "examplecorp", "workspace", "show")
    envs = {e["file"]: e for e in data["environments"]}
    assert envs["broken.yaml"]["error"] and envs["broken.yaml"]["devices"] == []
    assert envs["bad.yaml"]["error"].startswith("segments")
    assert envs["examplecorp.yaml"]["error"] is None
    assert {s["file"]: s["error"] is not None for s in data["scenarios"]}["junk.yaml"]
    assert {s["file"]: s["error"] is not None for s in data["streams"]}["junk.yaml"]
    assert run("-w", "examplecorp", "workspace", "show").exit_code == 0  # text output too


def test_overrides_are_marked_when_they_shadow_the_library(ws, library):
    (ws / "profiles").mkdir(exist_ok=True)
    shadow = (library / "fortinet" / "fortigate" / "traffic.yaml").read_bytes().decode()
    shadow = shadow.replace("revision: 3", "revision: 9", 1)
    (ws / "profiles" / "traffic.yaml").write_bytes(shadow.encode())
    (ws / "profiles" / "broken.yaml").write_text("id: [\n", encoding="utf-8")
    data = jrun("-w", "examplecorp", "workspace", "show")
    [override] = data["overrides"]
    assert override["id"] == "fortinet.fortigate.traffic"
    assert override["revision"] == 9 and override["shadows_library"] is True
    assert override["status"] == "approved"
    assert any(line.startswith("broken.yaml") for line in data["profile_errors"])
    text = run("-w", "examplecorp", "workspace", "show").stdout
    assert "fortinet.fortigate.traffic  rev 9" in text and "(shadows library)" in text


def _scenario_run(ws: Path) -> None:
    result = run("-w", "examplecorp", "run", "log4shell-dmz")
    assert result.exit_code == 0, result.output


def test_library_profile_changed_since_the_last_run(ws, library):
    _scenario_run(ws)
    clean = jrun("-w", "examplecorp", "workspace", "show")
    assert clean["profile_changes"] == [] and clean["profiles_used"] >= 2

    ips = library / "fortinet" / "fortigate" / "utm_ips.yaml"
    old = yaml.safe_load(ips.read_text(encoding="utf-8"))["revision"]
    _edit(ips, f"revision: {old}", f"revision: {old + 1}")
    data = jrun("-w", "examplecorp", "workspace", "show")
    [change] = data["profile_changes"]
    assert change["id"] == IPS and change["state"] == "changed"
    assert (change["old_revision"], change["new_revision"]) == (old, old + 1)
    assert change["old_source"] == "library" and change["new_source"] == "library"
    assert change["run_id"] == data["runs"][0]["run_id"]
    text = run("-w", "examplecorp", "workspace", "show").stdout
    assert f"{IPS}  changed: rev {old} -> {old + 1}" in text

    # a workspace override with the same id wins and counts as a change too
    (ws / "profiles").mkdir(exist_ok=True)
    shutil.copyfile(library / "fortinet" / "fortigate" / "traffic.yaml", ws / "profiles" / "t.yaml")
    _edit(ws / "profiles" / "t.yaml", "revision: 3", "revision: 5")
    changes = {
        c["id"]: c for c in jrun("-w", "examplecorp", "workspace", "show")["profile_changes"]
    }
    assert changes[IPS]["state"] == "changed"


def test_missing_profile_is_marked(ws, library):
    _scenario_run(ws)
    (library / "panw" / "panos" / "threat.yaml").unlink()
    data = jrun("-w", "examplecorp", "workspace", "show")
    changes = {c["id"]: c for c in data["profile_changes"]}
    assert changes[THREAT]["state"] == "missing"
    assert changes[THREAT]["new_revision"] is None and changes[THREAT]["old_revision"]
    assert "MISSING" in run("-w", "examplecorp", "workspace", "show").stdout


def test_only_the_newest_run_that_used_a_profile_counts(ws, library):
    _scenario_run(ws)
    ips = library / "fortinet" / "fortigate" / "utm_ips.yaml"
    old = yaml.safe_load(ips.read_text(encoding="utf-8"))["revision"]
    _edit(ips, f"revision: {old}", f"revision: {old + 1}")
    # the library file is edited after approval, so firing it needs --allow-draft
    fired = run("-w", "examplecorp", "fire", IPS, "-n", "2", "--allow-draft", "--out", "-")
    assert fired.exit_code == 0, fired.output
    data = jrun("-w", "examplecorp", "workspace", "show")
    assert IPS not in {c["id"] for c in data["profile_changes"]}  # the fire run is the newest


def test_last_runs_are_listed_with_kind_time_count_and_status(ws, library):
    _scenario_run(ws)
    assert run("-w", "examplecorp", "fire", "--stream", "dc-firewalls", "-n", "7").exit_code == 0
    sample = ws / "in.log"
    sample.write_text("a\nb\nc\n", encoding="utf-8")
    assert run("-w", "examplecorp", "replay", str(sample), "--out", "-").exit_code == 0
    data = jrun("-w", "examplecorp", "workspace", "show")
    assert data["runs_total"] == 3
    kinds = [r["kind"] for r in data["runs"]]
    assert kinds == ["replay", "fire", "run"]
    replay, fire, scenario = data["runs"]
    assert fire["lines"] == 7 and fire["subject"] == "dc-firewalls"
    assert replay["lines"] == 3 and replay["status"] == "completed"
    assert scenario["subject"] == "log4shell-dmz" and scenario["lines"] > 0
    assert all(r["time"] and r["errors"] == [] for r in data["runs"])
    assert fire["sink"] and replay["sink"]
    limited = jrun("-w", "examplecorp", "workspace", "show", "--runs", "1")
    assert len(limited["runs"]) == 1 and limited["runs_total"] == 3
    assert jrun("-w", "examplecorp", "workspace", "show", "--runs", "0")["runs"] == []


def test_run_with_errors_and_old_style_run_json(ws):
    runs = ws / "runs"
    old = runs / "20260101T000000Z-fire"
    old.mkdir(parents=True)
    (old / "run.json").write_text('{"run_id": "20260101T000000Z-fire"}', encoding="utf-8")
    odd = runs / "odd"
    odd.mkdir()
    (odd / "run.json").write_text(
        json.dumps(
            {
                "kind": "scenario",
                "run_at": "2026-02-01T00:00:00Z",
                "profiles": ["x", {"id": 5}, {"id": "gone.profile", "revision": 2}],
                "sink": "syslog",
                "counts": [1],
                "errors": [{"type": "SendError", "message": "refused"}, "plain"],
            }
        ),
        encoding="utf-8",
    )
    (runs / "torn").mkdir()
    (runs / "torn" / "run.json").write_text("{not json", encoding="utf-8")
    (runs / "list").mkdir()
    (runs / "list" / "run.json").write_text("[1]", encoding="utf-8")
    data = jrun("-w", "examplecorp", "workspace", "show", "--runs", "10")
    by_id = {r["run_id"]: r for r in data["runs"]}
    assert by_id["20260101T000000Z-fire"]["kind"] == "unknown"
    assert by_id["20260101T000000Z-fire"]["lines"] is None
    assert by_id["odd"]["kind"] == "run" and by_id["odd"]["status"] == "failed"
    assert by_id["odd"]["errors"] == ["refused", "plain"] and by_id["odd"]["lines"] is None
    assert by_id["torn"]["status"] == "incomplete" and by_id["list"]["status"] == "incomplete"
    assert {c["id"]: c["state"] for c in data["profile_changes"]} == {"gone.profile": "missing"}
    assert run("-w", "examplecorp", "workspace", "show").exit_code == 0


def test_list_shows_the_last_run_time(ws):
    before = {w["name"]: w for w in jrun("workspace", "list")["workspaces"]}
    assert before["examplecorp"]["last_run_at"] is None
    _scenario_run(ws)
    after = {w["name"]: w for w in jrun("workspace", "list")["workspaces"]}
    stamp = after["examplecorp"]["last_run_at"]
    assert stamp and stamp.startswith("20")
    shown = jrun("-w", "examplecorp", "workspace", "show")["runs"][0]["time"]
    assert stamp == shown
    assert after["x"]["last_run_at"] is None
    assert "last run 20" in run("workspace", "list").stdout
