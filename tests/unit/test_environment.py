"""Environment model: validation, `env check`, `schema environment`, lab-default."""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path

import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.env.lab_default import LabEntities, lab_environment
from synthlog.models.environment import EnvironmentFile
from synthlog.services.environment import check_references

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
EXAMPLE_ENV = EXAMPLE / "environments" / "examplecorp.yaml"
FIXTURE = ROOT / "tests" / "fixtures" / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
runner = CliRunner()


def example() -> dict:
    return yaml.safe_load(EXAMPLE_ENV.read_text(encoding="utf-8"))


def write(tmp_path: Path, data: dict, name: str = "env.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def check(*args: str):
    return runner.invoke(app, ["env", "check", *args])


def issues_of(data: dict) -> list[tuple[str | None, str]]:
    env = EnvironmentFile.model_validate(data)
    return [(i.path, i.message) for i in check_references(env)]


def test_examplecorp_passes_env_check_by_path_and_by_name():
    by_path = check(str(EXAMPLE_ENV))
    assert by_path.exit_code == 0, by_path.output
    assert "segments: 4, hosts: 2, users: 2, devices: 3" in by_path.output
    by_name = runner.invoke(app, ["--workspace", str(EXAMPLE), "env", "check", "examplecorp"])
    assert by_name.exit_code == 0, by_name.output


def test_check_json_summary():
    result = check(str(EXAMPLE_ENV), "--json")
    assert result.exit_code == 0
    data = json.loads(result.stdout)["data"]
    assert data["ok"] and data["id"] == "examplecorp"
    assert data["counts"] == {"segments": 4, "hosts": 2, "users": 2, "devices": 3}


def test_lab_default_checks_clean_and_is_the_default():
    for args in ([], ["lab-default"]):
        result = check(*args)
        assert result.exit_code == 0, result.output
        assert "ok: lab-default" in result.output
    assert not issues_of(lab_environment().model_dump())


def test_example_environment_has_no_cross_reference_issues():
    assert issues_of(example()) == []


def test_interface_to_unknown_segment_exits_1_with_field_path(tmp_path):
    data = example()
    data["devices"][0]["interfaces"]["port5"]["segment"] = "dmz2"
    path = write(tmp_path, data)
    text = check(str(path))
    assert text.exit_code == 1
    assert "unknown segment 'dmz2'" in text.stderr
    assert "devices.0.interfaces.port5.segment" in text.stderr
    result = check(str(path), "--json")
    assert result.exit_code == 1
    error = json.loads(result.stdout)["error"]
    assert error["path"] == "devices.0.interfaces.port5.segment"


def test_reference_rules():
    data = example()
    data["hosts"][0]["owner"] = "nobody"
    data["hosts"][1]["segment"] = "ghost"
    data["hosts"].append({"name": "stray", "ip": "198.51.100.9"})
    data["hosts"].append({"name": "wrong", "ip": "10.30.0.5", "segment": "dmz"})
    data["hosts"].append({"name": "FIN-lt-0231", "ip": "10.30.0.6"})
    data["hosts"].append({"name": "twin", "ip": "10.30.0.5", "segment": "servers"})
    data["hosts"][0]["agents"] = ["sysmon", "sysmon"]
    data["users"].append({"name": "IT.Admin"})
    data["segments"].append({"name": "internet", "cidr": "198.18.0.0/15"})
    data["segments"].append({"name": "inner", "cidr": "10.20.5.0/24"})
    data["devices"].append({"id": "PA-DC"})
    found = dict(issues_of(data))
    assert found["hosts.0.owner"] == "unknown user 'nobody'"
    assert found["hosts.1.segment"] == "unknown segment 'ghost'"
    assert found["hosts.2.ip"] == "198.51.100.9 is not in any segment"
    assert found["hosts.3.ip"] == "10.30.0.5 is not in segment 'dmz'"
    assert found["hosts.4.name"] == "duplicate host name 'FIN-lt-0231'"
    assert found["hosts.5.ip"] == "address 10.30.0.5 is already used by host 'wrong'"
    assert found["hosts.0.agents.1"] == "duplicate agent 'sysmon'"
    assert found["users.2.name"] == "duplicate user name 'IT.Admin'"
    assert found["segments.4.name"] == "duplicate segment name 'internet'"
    assert found["segments.5.cidr"] == "10.20.5.0/24 overlaps segment 'user_lan' (10.20.0.0/16)"
    assert found["devices.3.id"] == "duplicate device id 'PA-DC'"


def test_structural_errors_name_the_field(tmp_path):
    cases = {
        "segments.0.cidr": lambda d: d["segments"][0].update(cidr="10.0.0.1/8"),
        "hosts.0.ip": lambda d: d["hosts"][0].update(ip="10.20.31"),
        "devices.0.source_ip": lambda d: d["devices"][0].update(source_ip="not-an-ip"),
        "devices.1.interfaces.ethernet1/1.segment": lambda d: d["devices"][1]["interfaces"][
            "ethernet1/1"
        ].pop("segment"),
        "hosts.1.colour": lambda d: d["hosts"][1].update(colour="red"),
        "segments.1.name": lambda d: d["segments"][1].pop("name"),
    }
    for path_expected, mutate in cases.items():
        data = copy.deepcopy(example())
        mutate(data)
        result = check(str(write(tmp_path, data)), "--json")
        assert result.exit_code == 1, path_expected
        assert json.loads(result.stdout)["error"]["path"] == path_expected


def test_several_problems_are_all_listed(tmp_path):
    data = example()
    data["hosts"][0]["owner"] = "nobody"
    data["devices"][0]["interfaces"]["port1"]["segment"] = "nowhere"
    result = check(str(write(tmp_path, data)))
    assert result.exit_code == 1
    assert "hosts.0.owner" in result.stderr
    assert "devices.0.interfaces.port1.segment" in result.stderr


def test_minimal_device_only_file_is_valid(tmp_path):
    path = write(tmp_path, {"devices": [{"name": "fgt-a", "source_ip": "10.0.0.5"}]})
    result = check(str(path), "--json")
    assert result.exit_code == 0
    assert json.loads(result.stdout)["data"]["counts"]["devices"] == 1


def test_inline_device_without_interfaces_warns(tmp_path):
    path = write(tmp_path, {"devices": [{"id": "fw", "inline": True}]})
    result = check(str(path))
    assert result.exit_code == 0
    assert "warning: device 'fw' is inline but has no interfaces" in result.output


def test_missing_file_is_exit_2():
    assert check("no-such-environment").exit_code == 2


def test_schema_environment_is_a_valid_json_schema():
    result = runner.invoke(app, ["schema", "environment"])
    assert result.exit_code == 0
    schema = json.loads(result.stdout)
    assert schema["type"] == "object"
    assert {"segments", "hosts", "users", "devices"} <= set(schema["properties"])
    defs = schema["$defs"]
    assert {"Segment", "Host", "User", "EnvDevice", "Interface"} <= set(defs)
    assert defs["Interface"]["required"] == ["segment"]
    assert defs["Segment"]["additionalProperties"] is False


def test_lab_environment_matches_mode_1_entities_and_is_deterministic():
    env = lab_environment(5)
    assert env == lab_environment(5)
    assert env != lab_environment(6)
    entities = LabEntities(5)
    assert [h.name for h in env.hosts] == [h["name"] for h in entities.hosts]
    assert [h.ip for h in env.hosts] == [h["ip"] for h in entities.hosts]
    assert [u.sid for u in env.users] == [u["sid"] for u in entities.users]
    ids = {"fgt-lab-01", "pa-lab-01", "cp-gw-01", "v1-tenant-01", "asa-lab-01"}
    assert {d.id for d in env.devices} == ids
    assert all(d.source_ip.startswith("192.0.2.") for d in env.devices)


def test_fire_still_works_with_lab_default_and_with_a_full_env(tmp_path, synthlog_home):
    lib = tmp_path / "lib" / "fortinet" / "fortigate"
    lib.mkdir(parents=True)
    shutil.copy(FIXTURE, lib / "utm_ips.yaml")
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(
        f"library: {(tmp_path / 'lib').as_posix()}\n", encoding="utf-8"
    )
    base = ["fire", "fortinet.fortigate.utm_ips", "--start", "2026-11-30T07:00:00Z", "--count", "3"]
    plain = runner.invoke(app, base)
    assert plain.exit_code == 0, plain.stderr
    full = runner.invoke(app, [*base, "--env", str(EXAMPLE_ENV)])
    assert full.exit_code == 0, full.stderr
    assert plain.stdout_bytes == full.stdout_bytes  # stdout sink: source_ip changes nothing
    bad = write(tmp_path, {"devices": [{"id": "x", "interfaces": {"p": {"segment": "zz"}}}]})
    refused = runner.invoke(app, [*base, "--env", str(bad)])
    assert refused.exit_code == 1
    assert "unknown segment 'zz'" in refused.stderr
