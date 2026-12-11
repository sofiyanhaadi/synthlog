"""Workspace isolation, `workspace init --from` and two workspaces side by side."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
runner = CliRunner()


def run(*args):
    return runner.invoke(app, list(args))


def jrun(*args):
    result = run(*args, "--json")
    stream = result.stdout if result.exit_code == 0 else result.stderr or result.stdout
    return result, json.loads(stream)


def snapshot(folder: Path) -> dict[str, str]:
    return {
        p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }


@pytest.fixture
def pair(tmp_path: Path, synthlog_home: Path):
    """infra-a (registered) and infra-b copied from it."""
    folder = tmp_path / "infra-a"
    shutil.copytree(EXAMPLE, folder)
    cfg = (folder / "synthlog.yaml").read_text(encoding="utf-8")
    (folder / "synthlog.yaml").write_text(cfg.replace("name: examplecorp", "name: infra-a"))
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "workspaces.yaml").write_text(
        yaml.safe_dump({"infra-a": str(folder.resolve())}), encoding="utf-8"
    )
    (folder / "notes.md").write_text("scratch\n", encoding="utf-8")
    assert run("-w", "infra-a", "run", "log4shell-dmz").exit_code == 0
    return folder


def init_b(tmp_path: Path, source: str = "infra-a"):
    target = tmp_path / "infra-b"
    result, doc = jrun("workspace", "init", "infra-b", "--from", source, "--path", str(target))
    return target, result, doc


def test_from_copies_files_without_runs(pair, tmp_path):
    target, result, doc = init_b(tmp_path)
    assert result.exit_code == 0, result.output
    data = doc["data"]
    assert data["name"] == "infra-b" and data["source"] == str(pair.resolve())
    assert "synthlog.yaml" in data["copied"]
    assert "environments/examplecorp.yaml" in data["copied"]
    assert "streams/dc-firewalls.yaml" in data["copied"]
    assert "scenarios/log4shell-dmz.yaml" in data["copied"]
    assert data["skipped"] == ["notes.md"]
    assert (pair / "runs").is_dir() and any((pair / "runs").iterdir())
    assert (target / "runs").is_dir() and not any((target / "runs").iterdir())
    assert (target / ".gitignore").read_text().strip() == "runs/"
    assert not (target / "notes.md").exists()
    cfg = yaml.safe_load((target / "synthlog.yaml").read_text())
    assert cfg["name"] == "infra-b"
    assert cfg["description"] == yaml.safe_load((pair / "synthlog.yaml").read_text())["description"]
    registry = yaml.safe_load((Path(os.environ["SYNTHLOG_HOME"]) / "workspaces.yaml").read_text())
    assert registry["infra-b"] == str(target.resolve())


def test_from_keeps_comments_targets_and_defaults(pair, tmp_path):
    (pair / "synthlog.yaml").write_text(
        "# lab one\nname: infra-a\ndescription: A\ndefaults:\n  products:\n"
        '    firewall_ngfw: fortinet.fortigate\ntargets:\n  lab: "syslog://127.0.0.1:514?proto=udp"\n',
        encoding="utf-8",
    )
    target, result, _ = init_b(tmp_path)
    assert result.exit_code == 0
    text = (target / "synthlog.yaml").read_text()
    assert text.startswith("# lab one\nname: infra-b\n")
    cfg = yaml.safe_load(text)
    assert cfg["defaults"]["products"] == {"firewall_ngfw": "fortinet.fortigate"}
    assert cfg["targets"] == {"lab": "syslog://127.0.0.1:514?proto=udp"}


def test_from_a_path_and_overrides_are_copied(pair, tmp_path):
    override = pair / "profiles" / "sub" / "o.yaml"
    override.parent.mkdir(parents=True)
    override.write_text("id: x\n", encoding="utf-8")
    target = tmp_path / "copy"
    result = run("workspace", "init", "infra-c", "--from", str(pair), "--path", str(target))
    assert result.exit_code == 0, result.output
    assert (target / "profiles" / "sub" / "o.yaml").read_text() == "id: x\n"


def test_from_errors(pair, tmp_path):
    result, doc = jrun("workspace", "init", "z", "--from", "nope", "--path", str(tmp_path / "z"))
    assert result.exit_code == 2 and "unknown source workspace" in doc["error"]["message"]
    assert not (tmp_path / "z").exists()

    full = tmp_path / "full"
    full.mkdir()
    (full / "f.txt").write_text("x")
    result = run("workspace", "init", "z", "--from", "infra-a", "--path", str(full))
    assert result.exit_code == 2 and "not empty" in result.stderr
    assert "z" not in yaml.safe_load(
        (Path(os.environ["SYNTHLOG_HOME"]) / "workspaces.yaml").read_text()
    )

    inside = pair / "inner"
    assert run("workspace", "init", "z", "--from", "infra-a", "--path", str(inside)).exit_code == 2
    assert run("workspace", "init", "z", "--from", "infra-a", "--description", "d").exit_code == 2
    assert run("workspace", "init", "Bad", "--from", "infra-a").exit_code == 2


def test_sc15_changes_and_runs_in_b_leave_a_untouched(pair, tmp_path):
    target, result, _ = init_b(tmp_path)
    assert result.exit_code == 0
    before = snapshot(pair)
    runs_before = sorted(p.name for p in (pair / "runs").iterdir())

    env_b = target / "environments" / "examplecorp.yaml"
    env_b.write_text(
        env_b.read_text(encoding="utf-8").replace("10.0.0.11", "10.0.0.99"), encoding="utf-8"
    )
    scenario_b = target / "scenarios" / "log4shell-dmz.yaml"
    scenario_b.write_text(
        scenario_b.read_text(encoding="utf-8").replace("seed: 42", "seed: 43"), encoding="utf-8"
    )
    result = run("-w", "infra-b", "run", "log4shell-dmz")
    assert result.exit_code == 0, result.output

    assert snapshot(pair) == before  # byte-identical, and no new run folder in infra-a
    assert sorted(p.name for p in (pair / "runs").iterdir()) == runs_before
    assert len(list((target / "runs").iterdir())) == 1
    assert "10.0.0.99" in env_b.read_text()
    assert "10.0.0.11" in (pair / "environments" / "examplecorp.yaml").read_text()


def _use_environment(workspace: Path, ref: str) -> None:
    path = workspace / "scenarios" / "log4shell-dmz.yaml"
    path.write_text(
        path.read_text(encoding="utf-8").replace("environment: examplecorp", f"environment: {ref}"),
        encoding="utf-8",
    )


@pytest.mark.parametrize("command", [("scenario", "check"), ("run",)])
def test_reference_outside_the_workspace_is_refused(pair, tmp_path, command):
    target, _, _ = init_b(tmp_path)
    ref = "../infra-a/environments/examplecorp.yaml"  # a real file of infra-a
    _use_environment(target, ref)
    result, doc = jrun("-w", "infra-b", *command, "log4shell-dmz")
    assert result.exit_code == 1, result.output
    assert doc["error"]["path"] == "environment"
    assert doc["error"]["message"] == f"environment: '{ref}' is outside workspace infra-b"
    assert not any((target / "runs").iterdir())


def test_reference_to_a_missing_outside_file_is_still_a_validation_error(pair, tmp_path):
    target, _, _ = init_b(tmp_path)
    _use_environment(target, "../infra-a/environments/nope.yaml")
    result = run("-w", "infra-b", "scenario", "check", "log4shell-dmz")
    assert result.exit_code == 1 and "outside workspace infra-b" in result.stderr


def test_absolute_reference_is_refused(pair, tmp_path):
    target, _, _ = init_b(tmp_path)
    absolute = (pair / "environments" / "examplecorp.yaml").resolve().as_posix()
    _use_environment(target, f"'{absolute}'")
    result, doc = jrun("-w", "infra-b", "scenario", "check", "log4shell-dmz")
    assert result.exit_code == 1
    assert doc["error"]["path"] == "environment"
    assert "absolute path" in doc["error"]["message"]
    # even a path that points inside the workspace: a copy would keep pointing at the original
    inside = (target / "environments" / "examplecorp.yaml").resolve().as_posix()
    _use_environment(target, f"'{absolute}'")
    scenario = target / "scenarios" / "log4shell-dmz.yaml"
    scenario.write_text(scenario.read_text().replace(absolute, inside), encoding="utf-8")
    assert run("-w", "infra-b", "scenario", "check", "log4shell-dmz").exit_code == 1


def test_relative_reference_inside_the_workspace_works(pair, tmp_path):
    target, _, _ = init_b(tmp_path)
    _use_environment(target, "environments/examplecorp.yaml")
    assert run("-w", "infra-b", "scenario", "check", "log4shell-dmz").exit_code == 0
    _use_environment(target, "environments/../environments/examplecorp.yaml")
    assert run("-w", "infra-b", "scenario", "check", "log4shell-dmz").exit_code == 0


def test_symlink_escaping_the_workspace_is_refused(pair, tmp_path):
    target, _, _ = init_b(tmp_path)
    link = target / "environments" / "linked.yaml"
    try:
        link.symlink_to((pair / "environments" / "examplecorp.yaml").resolve())
    except (OSError, NotImplementedError):
        pytest.skip("symlinks need extra privileges here")
    _use_environment(target, "linked")
    result, doc = jrun("-w", "infra-b", "scenario", "check", "log4shell-dmz")
    assert result.exit_code == 1
    assert doc["error"]["message"] == "environment: 'linked' is outside workspace infra-b"


def test_from_does_not_copy_symlinks(pair, tmp_path):
    link = pair / "environments" / "linked.yaml"
    try:
        link.symlink_to((pair / "environments" / "examplecorp.yaml").resolve())
    except (OSError, NotImplementedError):
        pytest.skip("symlinks need extra privileges here")
    target, result, doc = init_b(tmp_path)
    assert result.exit_code == 0
    assert not (target / "environments" / "linked.yaml").exists()
    assert "environments/linked.yaml (symlink)" in doc["data"]["skipped"]


def test_stream_environment_outside_is_refused_and_builtin_works(pair, tmp_path):
    target, _, _ = init_b(tmp_path)
    stream = target / "streams" / "dc-firewalls.yaml"
    text = stream.read_text(encoding="utf-8")
    assert "environment: lab-default" in text
    ok = run("-w", "infra-b", "fire", "--stream", "dc-firewalls", "-n", "2", "--allow-draft")
    assert ok.exit_code == 0, ok.output
    stream.write_text(
        text.replace("environment: lab-default", "environment: ../infra-a/environments/x.yaml"),
        encoding="utf-8",
    )
    result, doc = jrun("-w", "infra-b", "fire", "--stream", "dc-firewalls", "-n", "2")
    assert result.exit_code == 1
    assert doc["error"]["path"] == "environment"
    assert "outside workspace infra-b" in doc["error"]["message"]


def test_paths_typed_on_the_command_line_stay_allowed(pair, tmp_path):
    target, _, _ = init_b(tmp_path)
    outside = pair / "environments" / "examplecorp.yaml"
    assert run("-w", "infra-b", "env", "check", str(outside)).exit_code == 0
    # a scenario PATH argument and `--env PATH` too
    scenario_a = pair / "scenarios" / "log4shell-dmz.yaml"
    result = run("-w", "infra-b", "scenario", "check", str(scenario_a), "--env", str(outside))
    assert result.exit_code == 0, result.output
    assert run("-w", "infra-b", "env", "check").exit_code == 0  # lab-default


def test_junction_escaping_the_workspace_is_refused(pair, tmp_path):
    """Windows: a directory junction needs no privileges and resolves like a symlink."""
    if os.name != "nt":
        pytest.skip("directory junctions exist on Windows only")
    import subprocess

    target, _, _ = init_b(tmp_path)
    junction = target / "environments" / "ext"
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(pair / "environments")],
        capture_output=True,
    )
    if made.returncode != 0:
        pytest.skip("cannot create a junction here")
    _use_environment(target, "environments/ext/examplecorp.yaml")
    result = run("-w", "infra-b", "scenario", "check", "log4shell-dmz")
    assert result.exit_code == 1 and "outside workspace infra-b" in result.stderr
    # the copy skips what it cannot copy as a plain file
    junction.rmdir()


LAB_SCENARIO = """\
id: lab-smoke
environment: lab-default
start: 2026-11-30T07:00:00Z
duration: 10m
seed: 7
steps:
  - id: s1-process
    at: "+00:01:00"
    activities:
      - type: host.process
        host: {host}
        image: 'C:\\\\Windows\\\\System32\\\\cmd.exe'
        command_line: "cmd.exe /c whoami"
red_herrings:
  - id: rh-1
    at: "+00:05:00"
    activities:
      - {{type: auth.logon, host: {host}, user: {user}, outcome: failure}}
    note: "Mistyped password"
"""


def test_a_scenario_can_use_the_built_in_lab_default_environment(pair: Path):
    from synthlog.env.lab_default import lab_environment

    lab_host = lab_environment().hosts[0]
    host = lab_host.name
    (pair / "scenarios" / "lab-smoke.yaml").write_text(
        LAB_SCENARIO.format(host=host, user=lab_host.owner), encoding="utf-8"
    )
    result, doc = jrun("-w", "infra-a", "scenario", "check", "lab-smoke")
    assert result.exit_code == 0, result.stderr
    assert doc["data"]["environment"] == "lab-default"
    observers = {row["observer"] for row in doc["data"]["routing"]}
    assert f"{host}/sysmon" in observers and f"{host}/windows_security" in observers
    result, doc = jrun("-w", "infra-a", "run", "lab-smoke")
    assert result.exit_code == 0, result.stderr
    assert doc["data"]["events"] == 2
    record = json.loads((Path(doc["data"]["run_dir"]) / "run.json").read_text(encoding="utf-8"))
    assert record["environment"] == {"id": "lab-default", "file": "lab-default"}
