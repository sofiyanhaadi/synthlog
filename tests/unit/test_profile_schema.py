"""Profile schema, cross-reference checks, loader and the `profile` commands."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import InputError, ValidationFailed
from synthlog.profiles import loader
from synthlog.profiles.schema import Profile, check_references

FIXTURE = (
    Path(__file__).parents[1] / "fixtures" / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
)
runner = CliRunner()


def fixture_data() -> dict:
    return yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture
def library(tmp_path, synthlog_home) -> Path:
    """A library folder holding the fixture, wired in through <home>/config.yaml."""
    lib = tmp_path / "lib"
    target = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    shutil.copy(FIXTURE, target)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


def write_profile(folder: Path, data: dict, name: str = "p.yaml") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def load_error(tmp_path: Path, data: dict) -> ValidationFailed:
    path = write_profile(tmp_path / "bad", data)
    with pytest.raises(ValidationFailed) as info:
        loader.load_file(path)
    return info.value


# --- schema ---------------------------------------------------------------------------------


def test_spec_example_fixture_loads():
    profile = loader.load_file(FIXTURE)
    assert profile.id == "fortinet.fortigate.utm_ips"
    assert profile.family == "fortinet.fortigate"
    assert profile.representation_names == ["default"]
    assert profile.fields[2].from_ == "device.hostname"
    assert profile.pools["ips_signatures"][0].model_extra["cve"] == "CVE-2021-44228"
    assert profile.observes[0].set["action"].map == {"blocked": "dropped", "detected": "detected"}
    assert check_references(profile) == []


def test_bare_scalar_in_set_is_a_const():
    data = fixture_data()
    data["event_types"][0]["set"] = {"level": "critical"}
    profile = Profile.model_validate(data)
    assert profile.event_types[0].set["level"].const == "critical"


def test_event_types_default_to_one():
    data = fixture_data()
    del data["event_types"]
    data["observes"] = []
    profile = Profile.model_validate(data)
    assert [e.name for e in profile.event_types] == ["default"]


def test_quote_accepts_booleans():
    data = fixture_data()
    data["fields"][2]["quote"] = True
    data["fields"][3]["quote"] = False
    profile = Profile.model_validate(data)
    assert (profile.fields[2].quote, profile.fields[3].quote) == ("always", "never")


@pytest.mark.parametrize(
    ("mutate", "path"),
    [
        (lambda d: d["fields"][4].update(gen="time.weird"), "fields[4].gen"),
        (lambda d: d["fields"][2].update({"from": "nowhere.hostname"}), "fields[2].from"),
        (lambda d: d["fields"][6].update(gen="uuid"), "fields[6]"),  # two sources
        (lambda d: d["fields"].append({"name": "x"}), "fields[16]"),  # no source
        (lambda d: d["format"]["body"].update(pair_sep=5), "format.body.pair_sep"),
        (lambda d: d["format"]["envelope"].update(severity=9), "format.envelope.severity"),
        (lambda d: d.update(id="FortiGate"), "id"),
        (lambda d: d["provenance"].update(samples=["LogSample/x.log"]), "provenance.samples"),
        (lambda d: d.pop("vendor"), "vendor"),
        (lambda d: d["format"]["body"].update(type="yaml"), "format.body"),
    ],
)
def test_schema_errors_report_field_path(tmp_path, mutate, path):
    data = fixture_data()
    mutate(data)
    assert load_error(tmp_path, data).path == path


@pytest.mark.parametrize(
    ("mutate", "path"),
    [
        (lambda d: d["fields"][13].update(pool="nosuch"), "fields[13].pool"),
        (lambda d: d["observes"][0].update(event_type="nope"), "observes[0].event_type"),
        (lambda d: d["event_types"][0]["set"].update(nofield="x"), "event_types[0].set.nofield"),
        (lambda d: d["edge_cases"][0].update(field="nofield"), "edge_cases[0].field"),
        (lambda d: d["fields"].append(dict(d["fields"][0])), "fields[16].name"),
        (lambda d: d["provenance"].pop("reviewed_by"), "provenance.reviewed_by"),
        (lambda d: d["fields"][2].update({"from": "event.nofield"}), "fields[2]"),
        (
            lambda d: d["fields"][2].pop("from") and d["fields"][2].update(template="{nofield}"),
            "fields[2].template",
        ),
    ],
)
def test_reference_errors_report_field_path(tmp_path, mutate, path):
    data = fixture_data()
    mutate(data)
    assert load_error(tmp_path, data).path == path


def test_field_reference_cycle_is_rejected(tmp_path):
    data = fixture_data()
    data["fields"][7] = {"name": "type", "template": "{subtype}"}
    data["fields"][8] = {"name": "subtype", "from": "event.type"}
    error = load_error(tmp_path, data)
    assert error.path == "fields"
    assert "cycle" in error.message


def test_cycle_through_event_type_override_is_rejected(tmp_path):
    data = fixture_data()
    data["fields"][7] = {"name": "type", "template": "{subtype}"}
    data["event_types"][0]["set"] = {"subtype": {"from": "event.type"}}
    error = load_error(tmp_path, data)
    assert error.path == "event_types[0].set"
    assert "cycle" in error.message


def test_invalid_yaml_is_a_validation_failure(tmp_path):
    path = tmp_path / "broken.yaml"
    path.write_text("id: [unclosed\n", encoding="utf-8")
    with pytest.raises(ValidationFailed):
        loader.load_file(path)


# --- loader ---------------------------------------------------------------------------------


def test_workspace_override_wins(tmp_path, library):
    data = fixture_data()
    data["revision"] = 2
    ws = tmp_path / "ws-profiles"
    write_profile(ws, data)
    found, invalid = loader.discover(library, ws)
    assert invalid == []
    assert found["fortinet.fortigate.utm_ips"].source == "workspace"
    assert found["fortinet.fortigate.utm_ips"].profile.revision == 2


def test_duplicate_id_in_library_is_reported(tmp_path, library):
    write_profile(library / "_drafts", fixture_data(), "copy.yaml")
    found, invalid = loader.discover(library)
    assert "fortinet.fortigate.utm_ips" in found
    assert len(invalid) == 1 and invalid[0].field == "id" and "duplicate" in invalid[0].message


def test_get_unknown_and_broken(tmp_path, library):
    with pytest.raises(InputError):
        loader.get("nope.nope.nope", library)
    bad = fixture_data()
    bad["id"] = "acme.box.log"
    bad["fields"][0]["gen"] = "time.weird"
    write_profile(library / "_drafts", bad, "acme.yaml")
    with pytest.raises(ValidationFailed) as info:
        loader.get("acme.box.log", library)
    assert info.value.path == "fields[0].gen"


def test_missing_library_is_empty(tmp_path):
    assert loader.discover(tmp_path / "nothing") == ({}, [])


# --- CLI ------------------------------------------------------------------------------------


def test_profile_list_json(library, synthlog_home):
    result = runner.invoke(app, ["profile", "list", "--json"])
    assert result.exit_code == 0, result.output
    doc = json.loads(result.output)
    assert doc["ok"] is True and doc["workspace"] is None
    [item] = doc["data"]["profiles"]
    assert item["id"] == "fortinet.fortigate.utm_ips"
    assert item["source"] == "library" and item["status"] == "approved"
    assert item["event_types"] == ["utm_ips_signature"]
    assert len(item["sha256"]) == 64
    assert not (synthlog_home / "default").exists()  # library commands never create it


def test_profile_list_reports_invalid_files_without_failing(library):
    bad = fixture_data()
    bad["id"] = "acme.box.log"
    bad["fields"][0]["gen"] = "time.weird"
    write_profile(library / "_drafts", bad, "acme.yaml")
    result = runner.invoke(app, ["profile", "list", "--json"])
    assert result.exit_code == 0
    doc = json.loads(result.output)
    assert [p["id"] for p in doc["data"]["profiles"]] == ["fortinet.fortigate.utm_ips"]
    [bad_entry] = doc["data"]["invalid"]
    assert bad_entry["id"] == "acme.box.log" and bad_entry["field"] == "fields[0].gen"


def test_profile_list_includes_selected_workspace_overrides(library):
    assert runner.invoke(app, ["workspace", "init", "infra-a"]).exit_code == 0
    data = fixture_data()
    data["revision"] = 3
    ws_list = json.loads(runner.invoke(app, ["workspace", "list", "--json"]).output)
    ws_path = Path(ws_list["data"]["workspaces"][0]["path"])
    write_profile(ws_path / "profiles", data)
    doc = json.loads(runner.invoke(app, ["-w", "infra-a", "profile", "list", "--json"]).output)
    assert doc["data"]["workspace"] == "infra-a"
    [item] = doc["data"]["profiles"]
    assert (item["source"], item["revision"]) == ("workspace", 3)


def test_profile_list_status_filter(library):
    doc = json.loads(runner.invoke(app, ["profile", "list", "--status", "draft", "--json"]).output)
    assert doc["data"]["profiles"] == []
    assert runner.invoke(app, ["profile", "list", "--status", "bogus"]).exit_code == 2


def test_profile_show(library):
    result = runner.invoke(app, ["profile", "show", "fortinet.fortigate.utm_ips", "--json"])
    assert result.exit_code == 0
    doc = json.loads(result.output)
    assert doc["data"]["profile"]["fields"][2] == {"name": "devname", "from": "device.hostname"}
    assert runner.invoke(app, ["profile", "show", "nope.nope.nope"]).exit_code == 2


def test_profile_list_text(library):
    result = runner.invoke(app, ["profile", "list"])
    assert result.exit_code == 0
    assert "fortinet.fortigate.utm_ips  approved" in result.output


def test_schema_profile():
    result = runner.invoke(app, ["schema", "profile"])
    assert result.exit_code == 0
    schema = json.loads(result.output)
    assert {"id", "provenance", "format", "fields"} <= set(schema["required"])
    assert "from" in schema["$defs"]["FieldSpec"]["properties"]


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("fortigate-firewall-v5", True),
        (["fortigate-firewall-v5", "fortigate-firewall-v6"], True),
        ([], False),
        ([" "], False),
        (["a", "a"], False),
    ],
)
def test_wazuh_decoder_is_a_name_or_a_list(value, ok):
    from pydantic import ValidationError

    from synthlog.profiles.schema import SiemExpectation

    if ok:
        names = SiemExpectation(decoder=value).decoders
        assert names == ([value] if isinstance(value, str) else value)
    else:
        with pytest.raises(ValidationError):
            SiemExpectation(decoder=value)
