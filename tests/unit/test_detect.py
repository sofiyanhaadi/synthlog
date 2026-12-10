"""`detect` (SPEC 4.4.2, plan Task 24): one host.process gives a Sysmon 1 line and a Vision One
alert that name the same host, user, process and hash (SC #11)."""

from __future__ import annotations

import json
import random
import shutil
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.models.environment import EnvironmentFile
from synthlog.pipeline.activity import process_activity
from synthlog.scenario.activity import HostProcess
from synthlog.scenario.context import ScenarioContext

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
LIBRARY = ROOT / "profiles"
RUN_ID = "log4shell-dmz-20261130T070000Z"
MODEL = "Suspicious Encoded PowerShell Spawned by Office Application"
WORD = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
runner = CliRunner()


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    """A copy of the example workspace, so runs never land in examples/."""
    folder = tmp_path / "ws"
    shutil.copytree(EXAMPLE, folder, ignore=shutil.ignore_patterns("runs"))
    return folder


def run_cli(ws: Path, *args: str) -> Any:
    # --allow-draft: these tests are about detect, not about the approval state of the profiles
    return runner.invoke(
        app, ["--workspace", str(ws), "run", "log4shell-dmz", "--allow-draft", *args]
    )


def check_cli(ws: Path, *args: str) -> Any:
    return runner.invoke(
        app,
        ["--workspace", str(ws), "scenario", "check", "log4shell-dmz", "--allow-draft", *args],
    )


def edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


def scenario_file(ws: Path) -> Path:
    return ws / "scenarios" / "log4shell-dmz.yaml"


def env_file(ws: Path) -> Path:
    return ws / "environments" / "examplecorp.yaml"


def bundle_of(ws: Path, name: str = RUN_ID) -> Path:
    return ws / "runs" / name


def _all_manifest(bundle: Path) -> list[dict[str, Any]]:
    text = (bundle / "manifest.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


def manifest_of(bundle: Path) -> list[dict[str, Any]]:
    """The manifest without background noise (it has its own tests in test_background)."""
    return [m for m in _all_manifest(bundle) if m["label"] != "background"]


def _device_lines(bundle: Path, name: str) -> list[str]:
    """Log lines of a device without those the manifest labels `background`, in file order."""
    path = bundle / "logs" / name
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    device = name.removesuffix(".log")
    labels = [m["label"] for m in _all_manifest(bundle) if m["device"] == device]
    assert len(labels) == len(lines)
    return [line for line, label in zip(lines, labels, strict=True) if label != "background"]


def lines_of(bundle: Path, name: str) -> list[str]:
    return _device_lines(bundle, name)


def sysmon_1(line: str) -> dict[str, str]:
    root = ET.fromstring(line)
    assert root.find("e:System/e:EventID", NS).text == "1"
    data = {d.get("Name"): d.text or "" for d in root.findall("e:EventData/e:Data", NS)}
    data["Computer"] = root.find("e:System/e:Computer", NS).text
    return data


def indicators(alert: dict[str, Any]) -> dict[str, str]:
    return {i["field"]: i["value"] for i in alert["indicators"]}


def host_entity(alert: dict[str, Any]) -> dict[str, Any]:
    return next(e for e in alert["impactScope"]["entities"] if e["entityType"] == "host")


def account_entity(alert: dict[str, Any]) -> dict[str, Any]:
    return next(e for e in alert["impactScope"]["entities"] if e["entityType"] == "account")


# -- SC #11 -----------------------------------------------------------------------------


def test_sysmon_and_vision_one_agree_on_host_user_and_process(ws):
    result = run_cli(ws)
    assert result.exit_code == 0, result.output
    bundle = bundle_of(ws)
    [sysmon_line] = lines_of(bundle, "FIN-LT-0231.sysmon.log")
    [alert_line] = lines_of(bundle, "FIN-LT-0231.vision_one.log")
    sysmon = sysmon_1(sysmon_line)
    alert = json.loads(alert_line)
    found = indicators(alert)

    host = host_entity(alert)["entityValue"]
    assert host["name"] == "FIN-LT-0231"
    assert sysmon["Computer"].split(".")[0] == host["name"]
    assert host["ips"] == ["10.20.31.45"]
    assert account_entity(alert)["entityValue"] == sysmon["User"] == r"EXAMPLECORP\finance.user01"

    assert found["objectFilePath"] == sysmon["Image"] == POWERSHELL
    assert found["objectCmd"] == sysmon["CommandLine"]
    assert found["objectCmd"] == "powershell.exe -NoP -W Hidden -Enc <base64 omitted>"
    assert found["processCmd"] == sysmon["ParentCommandLine"] == f'"{WORD}"'
    assert sysmon["ParentImage"] == WORD
    assert sysmon["Hashes"] == f"SHA1={found['objectFileHashSha1']}"
    assert len(found["objectFileHashSha1"]) == 40
    assert alert["model"] == MODEL
    assert alert["id"].startswith("WB-")


def test_the_alert_has_its_own_log_and_manifest_line_with_the_steps_label(ws):
    assert run_cli(ws).exit_code == 0
    bundle = bundle_of(ws)
    manifest = manifest_of(bundle)
    assert len(manifest) == 7
    assert len(list((bundle / "logs").glob("*.log"))) == 5
    step = [m for m in manifest if m["step"] == "s2-macro-powershell"]
    assert [m["observer"] for m in step] == ["FIN-LT-0231/sysmon", "FIN-LT-0231/vision_one"]
    alert = step[1]
    assert alert["device"] == "FIN-LT-0231.vision_one"
    assert alert["profile"] == "trendmicro.vision_one.alert"
    assert alert["event_type"] == "default"
    assert alert["activity"] == "host.process" and alert["label"] == "attack"
    assert alert["mitre"] == ["T1059.001", "T1027"]
    assert alert["timestamp"] == step[0]["timestamp"] == "2026-11-30T07:41:00.000000Z"
    ids = [m["id"] for m in manifest]
    assert ids == sorted(ids) and len(set(ids)) == 7  # background lines sit between them
    record = json.loads((bundle / "run.json").read_text(encoding="utf-8"))
    assert record["counts"]["by_device"]["FIN-LT-0231.vision_one"] == 1
    assert "trendmicro.vision_one.alert" in {p["id"] for p in record["profiles"]}


def test_one_alert_per_activity_even_with_a_count(ws):
    edit(scenario_file(ws), "        detect: {", "        count: 3\n        detect: {")
    assert run_cli(ws).exit_code == 0
    bundle = bundle_of(ws)
    assert len(lines_of(bundle, "FIN-LT-0231.sysmon.log")) == 3
    assert len(lines_of(bundle, "FIN-LT-0231.vision_one.log")) == 1
    alert = next(m for m in manifest_of(bundle) if m["observer"].endswith("/vision_one"))
    assert alert["occurrence"] == 0
    assert alert["timestamp"] == "2026-11-30T07:41:00.000000Z"


def test_the_same_seed_gives_the_same_bundle(tmp_path):
    folders = []
    for name in ("a", "b"):
        folder = tmp_path / name
        shutil.copytree(EXAMPLE, folder, ignore=shutil.ignore_patterns("runs"))
        assert run_cli(folder).exit_code == 0
        folders.append(bundle_of(folder))

    def files(folder: Path) -> list[str]:
        return sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())

    first, second = folders
    names = files(first)
    assert names == files(second) and "logs/FIN-LT-0231.vision_one.log" in names
    for name in names:
        a, b = ((f / name).read_bytes() for f in folders)
        if name == "run.json":
            a, b = (
                json.dumps({k: v for k, v in json.loads(x).items() if k != "run_at"})
                for x in (a, b)
            )
        assert a == b, name


# -- scenario check ------------------------------------------------------------------------


def test_check_lists_the_alert_in_the_routing_table(ws):
    result = check_cli(ws, "--json")
    assert result.exit_code == 0, result.output
    rows = json.loads(result.stdout)["data"]["routing"]
    s2 = [r["observer"] for r in rows if r["id"] == "s2-macro-powershell"]
    assert s2 == ["FIN-LT-0231/sysmon", "FIN-LT-0231/vision_one"]
    alert = next(r for r in rows if r["observer"] == "FIN-LT-0231/vision_one")
    assert alert["profile"] == "trendmicro.vision_one.alert" and alert["count"] == 1
    text = check_cli(ws).output
    assert "FIN-LT-0231/vision_one" in text


def test_host_without_the_agent_warns_and_writes_no_alert(ws):
    edit(env_file(ws), "agents: [windows_security, sysmon, vision_one]", "agents: [sysmon]")
    result = check_cli(ws, "--json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)["data"]
    assert not any(r["observer"] and r["observer"].endswith("/vision_one") for r in data["routing"])
    warning = next(w for w in data["warnings"] if "detect ignored" in w)
    assert "steps.1.activities.0.detect.vision_one" in warning
    assert "FIN-LT-0231" in warning and "vision_one" in warning

    assert run_cli(ws).exit_code == 0
    bundle = bundle_of(ws)
    assert not (bundle / "logs" / "FIN-LT-0231.vision_one.log").exists()
    assert len(lines_of(bundle, "FIN-LT-0231.sysmon.log")) == 1
    assert len(manifest_of(bundle)) == 3  # two IPS lines and one Sysmon (no Security agent either)
    record = json.loads((bundle / "run.json").read_text(encoding="utf-8"))
    assert any("detect ignored" in w for w in record["warnings"])


def test_unknown_product_warns(ws):
    edit(scenario_file(ws), "detect: {vision_one:", "detect: {crowdstrike:")
    result = check_cli(ws, "--json")
    assert result.exit_code == 0, result.output
    warnings = json.loads(result.stdout)["data"]["warnings"]
    assert any("unknown detection product 'crowdstrike'" in w for w in warnings)
    assert run_cli(ws).exit_code == 0
    assert not (bundle_of(ws) / "logs" / "FIN-LT-0231.vision_one.log").exists()


def test_detect_on_other_activities_is_ignored_with_a_warning(ws):
    edit(
        scenario_file(ws),
        "        outcome: detected\n",
        '        outcome: detected\n        detect: {vision_one: "x"}\n',
    )
    result = check_cli(ws, "--json")
    assert result.exit_code == 0, result.output
    warnings = json.loads(result.stdout)["data"]["warnings"]
    assert any("only supported on host.process" in w for w in warnings)


def test_unknown_model_is_a_clean_failure_with_the_field_path(ws):
    edit(scenario_file(ws), MODEL, "Model That Is Not In The Pool")
    for result in (check_cli(ws, "--json"), run_cli(ws, "--json")):
        assert result.exit_code == 1, result.output
        error = json.loads(result.output)["error"]
        assert "Model That Is Not In The Pool" in error["message"]
        assert "pool 'models'" in error["message"] and "synthetic: true" in error["message"]
        assert error["path"] == "steps.1.activities.0.detect.vision_one"
    assert not (ws / "runs").exists()  # nothing written


def test_a_synthetic_model_in_a_workspace_override_runs_with_a_warning(ws):
    source = LIBRARY / "trendmicro" / "vision_one" / "alert.yaml"
    text = source.read_text(encoding="utf-8")
    entry = (
        "    - model: Invented Model\n"
        "      description: invented\n      score: 10\n      severity: low\n"
        "      rule_name: r\n      f1_name: a\n      f1_mitre: V9.T1\n"
        "      f2_name: b\n      f2_mitre: V9.T2\n"
        "      verified: false\n      synthetic: true\n      source: synthetic\n"
    )
    marker = "  models:\n"
    assert marker in text
    target = ws / "profiles" / "trendmicro" / "vision_one" / "alert.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(text.replace(marker, marker + entry, 1), encoding="utf-8")
    edit(scenario_file(ws), MODEL, "Invented Model")
    result = check_cli(ws, "--json")
    assert result.exit_code == 0, result.output
    warnings = json.loads(result.stdout)["data"]["warnings"]
    assert any("synthetic pool entry 'Invented Model'" in w for w in warnings)
    assert run_cli(ws).exit_code == 0
    alert = json.loads(lines_of(bundle_of(ws), "FIN-LT-0231.vision_one.log")[0])
    assert alert["model"] == "Invented Model" and alert["severity"] == "low"
    record = json.loads((bundle_of(ws) / "run.json").read_text(encoding="utf-8"))
    assert record["synthetic"]["events"] == 1


# -- the parent process --------------------------------------------------------------------


def test_host_process_without_detect_gives_sysmon_only_with_its_own_parent(ws):
    edit(
        scenario_file(ws),
        f"        parent: '{WORD}'\n",
        "        parent: 'C:\\Windows\\System32\\cmd.exe'\n",
    )
    edit(scenario_file(ws), f'        detect: {{vision_one: "{MODEL}"}}\n', "")
    result = run_cli(ws)
    assert result.exit_code == 0, result.output
    bundle = bundle_of(ws)
    assert not (bundle / "logs" / "FIN-LT-0231.vision_one.log").exists()
    assert len(manifest_of(bundle)) == 6
    [line] = lines_of(bundle, "FIN-LT-0231.sysmon.log")
    sysmon = sysmon_1(line)
    assert sysmon["ParentImage"] == r"C:\Windows\System32\cmd.exe"
    assert sysmon["ParentCommandLine"] == r"C:\Windows\System32\cmd.exe"  # no space: unquoted


def test_an_explicit_parent_command_line_is_the_same_in_both_lines(ws):
    edit(
        scenario_file(ws),
        f"        parent: '{WORD}'\n",
        f"        parent: '{WORD}'\n"
        '        parent_command_line: \'"C:\\Program Files\\x\\WINWORD.EXE" /n "Invoice.docm"\'\n',
    )
    assert run_cli(ws).exit_code == 0
    bundle = bundle_of(ws)
    sysmon = sysmon_1(lines_of(bundle, "FIN-LT-0231.sysmon.log")[0])
    alert = json.loads(lines_of(bundle, "FIN-LT-0231.vision_one.log")[0])
    expected = '"C:\\Program Files\\x\\WINWORD.EXE" /n "Invoice.docm"'
    assert sysmon["ParentCommandLine"] == indicators(alert)["processCmd"] == expected
    assert sysmon["ParentImage"] == WORD


def _context() -> ScenarioContext:
    env = yaml.safe_load(env_file_text())
    return ScenarioContext(
        EnvironmentFile.model_validate(env), 1, datetime(2026, 11, 30, 7, 0, tzinfo=UTC)
    )


def env_file_text() -> str:
    return (EXAMPLE / "environments" / "examplecorp.yaml").read_text(encoding="utf-8")


def _activity(**extra: Any) -> HostProcess:
    return HostProcess.model_validate(
        {"type": "host.process", "host": "FIN-LT-0231", "image": "a.exe", **extra}
    )


def test_parent_command_line_defaults_to_the_path_quoted_when_it_has_a_space():
    ctx = _context()
    spaced = ctx.activity(_activity(parent=WORD), None, "k")
    assert spaced["parent.image"] == WORD
    assert spaced["parent.command_line"] == f'"{WORD}"'
    bare = ctx.activity(_activity(parent=r"C:\Windows\system32\cmd.exe"), None, "k")
    assert bare["parent.command_line"] == bare["parent.image"] == r"C:\Windows\system32\cmd.exe"
    given = ctx.activity(_activity(parent=WORD, parent_command_line="WINWORD.EXE /x"), None, "k")
    assert given["parent.command_line"] == "WINWORD.EXE /x" and given["parent.image"] == WORD
    none = ctx.activity(_activity(), None, "k")
    assert "parent.image" not in none and "parent_command_line" not in none


def test_the_sha1_is_by_occurrence_key_so_both_agents_share_it():
    ctx = _context()
    a = ctx.activity(_activity(), None, "s2/0/0")
    b = ctx.activity(_activity(), None, "s2/0/0")
    c = ctx.activity(_activity(), None, "s2/0/1")
    assert a["sha1"] == b["sha1"] != c["sha1"]


def test_vision_one_agent_context_has_tenant_guid_ip_and_user():
    ctx = _context()
    host = ctx.env.hosts[0]
    from synthlog.profiles import loader

    profile = loader.load_file(LIBRARY / "trendmicro" / "vision_one" / "alert.yaml")
    device = ctx.host_device(host, "vision_one", profile)
    assert len(device.tenant_id) == 5 and device.tenant_id.isdigit()
    tenant = ctx.device(ctx.env.devices[2], profile)  # the environment's `v1` tenant device
    assert device.tenant_id == tenant.tenant_id  # same customer number as the tenant device
    host_ctx, user_ctx = ctx.host_and_user(host, "finance.user01")
    assert host_ctx["guid"] and host_ctx["ip"] == "10.20.31.45"
    assert user_ctx["name"] == r"EXAMPLECORP\finance.user01"
    assert ctx.host_context(host) == ctx.host_context(host)


def test_mode_1_process_activity_carries_the_parent_image():
    for seed in range(20):
        a = process_activity(random.Random(seed), {"account": "u"})
        assert a["parent.image"] in (WORD, r"C:\Windows\system32\cmd.exe")
        assert a["parent.command_line"].strip('"').startswith(a["parent.image"])
