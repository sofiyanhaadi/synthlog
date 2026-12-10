"""Scenario schema (SPEC 4.4.4) and `scenario check` (SC #12, plan Task 22)."""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.profiles import loader
from synthlog.scenario.detect import detect_alerts
from synthlog.scenario.router import Router
from synthlog.services.environment import load_environment
from synthlog.services.scenario import load_scenario

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
SCENARIO = EXAMPLE / "scenarios" / "log4shell-dmz.yaml"
LIBRARY = ROOT / "profiles"
SYNTH = ROOT / "tests" / "fixtures" / "synthetic" / "fortinet" / "fortigate" / "utm_ips.yaml"
runner = CliRunner()

ENV: dict[str, Any] = {
    "id": "mini",
    "segments": [
        {"name": "internet", "cidr": "203.0.113.0/24", "external": True},
        {"name": "dmz", "cidr": "10.10.50.0/24"},
        {"name": "lan", "cidr": "10.20.0.0/16"},
    ],
    "hosts": [
        {"name": "portal", "ip": "10.10.50.20", "role": "web"},
        {"name": "wks1", "ip": "10.20.0.5", "role": "workstation", "agents": ["sysmon"]},
    ],
    "devices": [
        {
            "id": "fgt-1",
            "profile_family": "fortinet.fortigate",
            "inline": True,
            "interfaces": {"p1": {"segment": "internet"}, "p2": {"segment": "dmz"}},
            "features": ["ips"],
        }
    ],
}
EXPLOIT = {
    "type": "net.exploit",
    "src": "203.0.113.77",
    "dst": "host:portal",
    "port": 80,
    "cve": "CVE-2021-44228",
}


def scenario_doc(*activities: dict[str, Any], **extra: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "id": "t1",
        "environment": "mini",
        "start": "2026-11-30T07:00:00Z",
        "duration": "1h",
        "steps": [{"id": "s1", "at": "+00:01:00", "activities": list(activities or [EXPLOIT])}],
    }
    return doc | extra


@pytest.fixture
def ws(tmp_path: Path, synthlog_home: Path) -> Path:
    """A workspace with the mini environment, on a library holding only the FortiGate IPS
    profile with two synthetic entries."""
    lib = tmp_path / "lib"
    shutil.copy(SYNTH, _dir(lib / "fortinet" / "fortigate") / SYNTH.name)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    folder = tmp_path / "ws"
    _dir(folder / "environments")
    (folder / "synthlog.yaml").write_text("name: ws\n", encoding="utf-8")
    dump(folder / "environments" / "mini.yaml", ENV)
    return folder


def _dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def dump(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def run_check(ws: Path, doc: dict[str, Any], *args: str):
    path = dump(_dir(ws / "scenarios") / "t1.yaml", doc)
    return runner.invoke(app, ["--workspace", str(ws), "scenario", "check", str(path), *args])


def warnings_of(result) -> list[str]:
    return [line for line in result.output.splitlines() if line.startswith("warning: ")]


# --- SC #12: the routing table is what the router gives -------------------------------------


def _router_rows() -> list[tuple]:
    scenario = load_scenario(SCENARIO)
    env = load_environment(scenario.environment, EXAMPLE)
    found, _ = loader.discover(LIBRARY)
    router = Router(env, [item.profile for item in found.values()])
    rows = []
    for moment in [*scenario.steps, *scenario.red_herrings]:
        for index, act in enumerate(moment.activities):
            alerts = detect_alerts(router, act, found, "activity").alerts
            for o in [*router.route(act).observations, *alerts]:
                rows.append(
                    (moment.id, index, act.type, o.observer, o.profile_id, o.event_type, o.outcome)
                )
    return rows


def test_log4shell_dmz_routing_equals_the_router():
    result = runner.invoke(
        app, ["--workspace", str(EXAMPLE), "scenario", "check", str(SCENARIO), "--json"]
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)["data"]
    table = [
        (r["id"], r["index"], r["type"], r["observer"], r["profile"], r["event_type"], r["outcome"])
        for r in data["routing"]
    ]
    assert table == _router_rows()
    assert data["warnings"] == []
    assert data["counts"] == {"steps": 2, "red_herrings": 1, "background": 2, "activities": 3}


def test_log4shell_dmz_is_seen_by_the_expected_devices():
    result = runner.invoke(
        app, ["--workspace", str(EXAMPLE), "scenario", "check", "log4shell-dmz", "--json"]
    )
    rows = json.loads(result.stdout)["data"]["routing"]
    by_step = {}
    for r in rows:
        by_step.setdefault(r["id"], []).append((r["observer"], r["profile"], r["event_type"]))
    assert by_step["s1-exploit"] == [
        ("fgt-dc-01", "fortinet.fortigate.utm_ips", "utm_ips_signature"),
        ("pa-dc", "panw.panos.threat", "threat_vulnerability"),
    ]
    assert by_step["s2-macro-powershell"] == [
        ("FIN-LT-0231/sysmon", "microsoft.windows.sysmon", "process_create"),
        ("FIN-LT-0231/vision_one", "trendmicro.vision_one.alert", "default"),
    ]
    assert [r for r in rows if r["id"] == "rh-1"][0]["label"] == "benign"
    assert {(o, e) for o, _, e in by_step["rh-1"]} == {
        ("FIN-LT-0231/windows_security", by_step["rh-1"][0][2])
    }
    assert [r["count"] for r in rows if r["id"] == "rh-1"] == [3]


def test_text_output_lists_the_table():
    result = runner.invoke(app, ["--workspace", str(EXAMPLE), "scenario", "check", str(SCENARIO)])
    assert result.exit_code == 0, result.output
    assert "routing:" in result.output
    assert any(
        "s1-exploit" in line and "fgt-dc-01" in line and "utm_ips_signature" in line
        for line in result.output.splitlines()
    )
    assert any(
        "rh-1 [benign]" in line and "auth.logon x3" in line for line in result.output.splitlines()
    )
    assert "warning:" not in result.output


def test_example_scenario_holds_no_attack_string():
    text = SCENARIO.read_text(encoding="utf-8")
    assert "jndi" not in text.lower()
    assert "placeholder" in text


# --- warnings ---------------------------------------------------------------------------------


def test_unobserved_activity_warns(ws):
    inside = {"type": "net.connection", "src": "wks1", "dst": "10.20.0.9", "port": 445}
    result = run_check(ws, scenario_doc(EXPLOIT, inside))
    assert result.exit_code == 0, result.output
    assert (
        "warning: steps.0.activities.1: net.connection is not recorded by any device or agent"
        in result.output
    )
    rows = json.loads(run_check(ws, scenario_doc(inside), "--json").stdout)["data"]["routing"]
    assert rows[0]["observer"] is None


@pytest.mark.parametrize(
    ("activity", "path"),
    [
        ({**EXPLOIT, "dst": "host:nope"}, "steps.0.activities.0.dst.host"),
        ({**EXPLOIT, "src": "nope"}, "steps.0.activities.0.src.host"),
        ({**EXPLOIT, "path": ["fgt-1", "ghost"]}, "steps.0.activities.0.path.1"),
        (
            {"type": "auth.logon", "host": "ghost", "user": "u"},
            "steps.0.activities.0.host",
        ),
    ],
)
def test_unknown_reference_exits_1_with_the_field_path(ws, activity, path):
    result = run_check(ws, scenario_doc(activity))
    assert result.exit_code == 1
    assert f"(at {path})" in result.output
    as_json = run_check(ws, scenario_doc(activity), "--json")
    assert as_json.exit_code == 1
    assert json.loads(as_json.stdout)["error"]["path"] == path


def test_several_problems_are_all_listed(ws):
    bad = [{**EXPLOIT, "dst": "host:nope"}, {**EXPLOIT, "src": "host:gone"}]
    result = run_check(ws, scenario_doc(*bad))
    assert result.exit_code == 1
    assert "(at steps.0.activities.0.dst.host)" in result.output
    assert "(at steps.0.activities.1.src.host)" in result.output


@pytest.mark.parametrize(
    ("extra", "path"),
    [
        (
            {
                "background": [
                    {
                        "activity": "net.connection",
                        "from": "segment:x",
                        "to": "segment:lan",
                        "rate": "1/s",
                    }
                ]
            },
            "background.0.from",
        ),
        (
            {"background": [{"activity": "auth.logon", "hosts": "role:ghost", "rate": "1/s"}]},
            "background.0.hosts",
        ),
        (
            {
                "steps": [
                    {"id": "s1", "at": "+00:01:00", "activities": [EXPLOIT], "raw": {"zz": ["x"]}}
                ]
            },
            "steps.0.raw.zz",
        ),
    ],
)
def test_unknown_segment_role_or_raw_device(ws, extra, path):
    result = run_check(ws, scenario_doc(**extra))
    assert result.exit_code == 1
    assert f"(at {path})" in result.output


def test_known_segment_role_and_raw_device_pass(ws):
    extra = {
        "background": [
            {
                "activity": "net.connection",
                "from": "segment:lan",
                "to": "segment:internet",
                "rate": "20/min",
            },
            {"activity": "auth.logon", "hosts": "role:workstation", "rate": "2/min"},
        ],
        "steps": [
            {"id": "s1", "at": "+00:01:00", "activities": [EXPLOIT], "raw": {"fgt-1": ["x"]}}
        ],
    }
    assert run_check(ws, scenario_doc(**extra)).exit_code == 0


@pytest.mark.parametrize(
    ("endpoint", "kind"),
    [
        ({"ip": "10.20.0.5"}, "private address"),
        ({"ip": "203.0.113.9"}, "documentation address"),
        ({"ip": "198.51.100.4"}, "documentation address"),
        ({"ip": "192.0.2.1"}, "documentation address"),
        ({"host": "portal"}, "private address"),
    ],
)
def test_country_on_a_non_public_address_warns(ws, endpoint, kind):
    src = dict(endpoint, country="Russian Federation")
    act = {**EXPLOIT, "src": src}
    result = run_check(ws, scenario_doc(act))
    assert result.exit_code == 0, result.output
    warns = [w for w in warnings_of(result) if "GeoIP" in w]
    assert len(warns) == 1
    assert "steps.0.activities.0.src.country" in warns[0]
    assert "Russian Federation" in warns[0] and kind in warns[0]


def test_country_on_a_public_address_or_none_is_quiet(ws):
    public = {**EXPLOIT, "src": {"ip": "8.8.8.8", "country": "United States"}}
    plain = {**EXPLOIT, "src": "10.20.0.5"}
    result = run_check(ws, scenario_doc(public, plain))
    assert not [w for w in warnings_of(result) if "GeoIP" in w]


def test_cve_without_a_pool_entry_names_device_and_profile(ws):
    result = run_check(ws, scenario_doc({**EXPLOIT, "cve": "CVE-2000-0001"}))
    assert result.exit_code == 0
    (warning,) = [w for w in warnings_of(result) if "CVE-2000-0001" in w]
    assert "has no entry" in warning
    assert "fortinet.fortigate.utm_ips" in warning and "fgt-1" in warning


def test_workspace_override_with_an_entry_clears_the_cve_warning(ws):
    doc = scenario_doc({**EXPLOIT, "cve": "CVE-2000-0001"})
    assert any("has no entry" in w for w in warnings_of(run_check(ws, doc)))
    profile = yaml.safe_load(SYNTH.read_text(encoding="utf-8"))
    profile["pools"]["ips_signatures"].append(
        {"cve": "CVE-2000-0001", "name": "Own.Entry", "id": 1, "severity": "high", "verified": True}
    )
    dump(_dir(ws / "profiles" / "fortinet" / "fortigate") / "utm_ips.yaml", profile)
    result = run_check(ws, doc)
    assert result.exit_code == 0, result.output
    assert warnings_of(result) == []


def test_unverified_entry_warns_that_the_vendor_did_not_confirm_it(ws):
    profile = yaml.safe_load(SYNTH.read_text(encoding="utf-8"))
    profile["pools"]["ips_signatures"].append(
        {
            "cve": "CVE-2000-0002",
            "name": "Guess.Name",
            "id": 2,
            "severity": "high",
            "verified": False,
        }
    )
    dump(_dir(ws / "profiles" / "fortinet" / "fortigate") / "utm_ips.yaml", profile)
    result = run_check(ws, scenario_doc({**EXPLOIT, "cve": "CVE-2000-0002"}))
    (warning,) = warnings_of(result)
    assert "verified: false" in warning and "not checked with the vendor" in warning
    assert "Guess.Name" in warning and "synthetic" not in warning


def test_synthetic_entry_warns_separately(ws):
    result = run_check(ws, scenario_doc({**EXPLOIT, "cve": "CVE-2099-0001"}))
    assert result.exit_code == 0, result.output
    warns = warnings_of(result)
    assert len(warns) == 2
    assert any("verified: false" in w and "not checked with the vendor" in w for w in warns)
    assert any("synthetic" in w and "will not fire" in w for w in warns)
    assert all("Example.Synthetic.Alpha" in w for w in warns)


def test_verified_entry_is_quiet(ws):
    assert warnings_of(run_check(ws, scenario_doc())) == []


def test_profile_that_is_not_approved_is_named_and_skipped(ws, tmp_path):
    lib = tmp_path / "lib" / "fortinet" / "fortigate" / "utm_ips.yaml"
    lib.write_text(
        lib.read_text(encoding="utf-8").replace("status: approved", "status: draft"),
        encoding="utf-8",
    )
    result = run_check(ws, scenario_doc())
    assert result.exit_code == 0
    warns = warnings_of(result)
    assert any("fortinet.fortigate.utm_ips has status 'draft'" in w for w in warns)
    assert any("not recorded by any device" in w for w in warns)
    with_draft = run_check(ws, scenario_doc(), "--allow-draft")
    assert not [w for w in warnings_of(with_draft) if "not recorded" in w]


def test_env_option_overrides_the_scenario_environment(ws):
    other = copy.deepcopy(ENV)
    other["devices"] = []
    dump(ws / "environments" / "empty.yaml", other)
    result = run_check(ws, scenario_doc(), "--env", "empty")
    assert result.exit_code == 0
    assert any("not recorded" in w for w in warnings_of(result))
    assert run_check(ws, scenario_doc(), "--env", "nowhere").exit_code == 2


def test_missing_scenario_file_is_an_input_error(ws):
    result = runner.invoke(app, ["--workspace", str(ws), "scenario", "check", "nothing.yaml"])
    assert result.exit_code == 2


# --- schema -----------------------------------------------------------------------------------


def _fails(ws: Path, doc: dict[str, Any], path: str, text: str) -> None:
    result = run_check(ws, doc)
    assert result.exit_code == 1, result.output
    assert f"(at {path})" in result.output, result.output
    assert text in result.output


def test_schema_errors_carry_field_paths(ws):
    _fails(ws, scenario_doc({**EXPLOIT, "port": "x"}), "steps.0.activities.0.port", "integer")
    _fails(ws, scenario_doc({**EXPLOIT, "bogus": 1}), "steps.0.activities.0.bogus", "Extra")
    _fails(ws, scenario_doc(EXPLOIT, extra_field=1), "extra_field", "Extra")
    _fails(ws, scenario_doc(EXPLOIT, start="2026-11-30T07:00:00"), "start", "timezone")
    _fails(ws, scenario_doc(EXPLOIT, duration="soon"), "duration", "invalid duration")


def test_step_rules(ws):
    step = {"id": "s1", "at": "+00:01:00", "activities": [EXPLOIT]}
    _fails(ws, scenario_doc(steps=[{**step, "at": "00:01:00"}]), "steps.0.at", "+HH:MM:SS")
    _fails(ws, scenario_doc(steps=[{**step, "at": "+02:00:01"}]), "steps.0.at", "after the end")
    _fails(ws, scenario_doc(steps=[step, step]), "steps.1.id", "duplicate id 's1'")
    _fails(ws, scenario_doc(steps=[{**step, "mitre": ["1190"]}]), "steps.0.mitre", "MITRE")
    _fails(ws, scenario_doc(steps=[{**step, "activities": []}]), "steps.0.activities", "at least 1")
    _fails(
        ws,
        scenario_doc(steps=[step], red_herrings=[{**step, "note": "n"}]),
        "red_herrings.0.id",
        "duplicate id",
    )
    _fails(ws, scenario_doc(red_herrings=[{**step, "id": "rh"}]), "red_herrings.0.note", "required")


def test_unquoted_yaml_offset_is_read_as_seconds(ws):
    path = _dir(ws / "scenarios") / "t1.yaml"
    path.write_text(
        "id: t1\nenvironment: mini\nstart: 2026-11-30T07:00:00Z\nduration: 1d\nsteps:\n"
        "  - id: s1\n    at: +12:00:00\n    activities:\n"
        "      - {type: net.exploit, src: 203.0.113.77, dst: 'host:portal', port: 80}\n",
        encoding="utf-8",
    )
    assert load_scenario(path).steps[0].at == "+12:00:00"


@pytest.mark.parametrize(
    ("item", "text"),
    [
        (
            {"activity": "net.connection", "from": "segment:lan", "rate": "1/s"},
            "needs 'from' and 'to'",
        ),
        (
            {"activity": "net.connection", "from": "lan", "to": "segment:dmz", "rate": "1/s"},
            "segment selector",
        ),
        ({"activity": "auth.logon", "rate": "1/s"}, "needs 'hosts'"),
        ({"activity": "auth.logon", "hosts": "workstation", "rate": "1/s"}, "role:NAME"),
        ({"activity": "auth.logon", "hosts": "role:web", "rate": "20"}, "invalid rate"),
        ({"activity": "auth.logon", "hosts": "role:web", "rate": "0/s"}, "invalid rate"),
        ({"activity": "dns.query", "hosts": "role:web", "rate": "1/s"}, "activity"),
    ],
)
def test_background_rules(ws, item, text):
    result = run_check(ws, scenario_doc(background=[item]))
    assert result.exit_code == 1
    assert "(at background.0" in result.output
    assert text in result.output


def test_background_rate_helpers():
    scenario = load_scenario(SCENARIO)
    assert [b.per_second for b in scenario.background] == [20 / 60, 2 / 60]
    assert scenario.background[0].from_ == "segment:user_lan"
    assert scenario.duration_seconds == 7200


def test_json_schema_command():
    result = runner.invoke(app, ["schema", "scenario"])
    assert result.exit_code == 0
    schema = json.loads(result.stdout)
    assert {"id", "environment", "start", "duration", "steps", "red_herrings", "background"} <= set(
        schema["properties"]
    )
    assert schema["additionalProperties"] is False
    assert "from" in schema["$defs"]["BackgroundItem"]["properties"]
