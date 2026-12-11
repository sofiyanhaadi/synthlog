"""The Trend Micro Vision One alert profile shipped in the repo library."""

from __future__ import annotations

import json
import random
import re
from datetime import UTC, datetime
from pathlib import Path

from synthlog.env.lab_default import LabEntities, lab_device
from synthlog.pipeline.activity import process_activity
from synthlog.pipeline.fire import render_lines
from synthlog.profiles import loader
from synthlog.profiles.schema import SAMPLE_REF_RE, check_references
from synthlog.render.engine import Engine
from synthlog.validate.shape import check_shape

ROOT = Path(__file__).parents[2]
LIBRARY = ROOT / "profiles"
FILE = LIBRARY / "trendmicro" / "vision_one" / "alert.yaml"
BUNDLED = ROOT / "samples" / "trend_micro_vision_one" / "alert" / "v1-alert-encoded-powershell.log"
BUNDLED_REF = "synthlog:samples/trend_micro_vision_one/alert/v1-alert-encoded-powershell.log"
START = datetime(2026, 11, 30, 7, 0, tzinfo=UTC)
ISO_SECONDS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
ISO_MILLIS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


def _load():
    return loader.load_file(FILE)


def _alerts(count: int = 40, seed: int = 7) -> list[dict]:
    lines = render_lines(_load(), seed=seed, start=START, interval=1.0, count=count)
    return [json.loads(x) for x in lines]


def test_profile_loads_and_references_are_consistent():
    profile = _load()
    assert profile.id == "trendmicro.vision_one.alert" and profile.revision == 2
    assert not check_references(profile)
    assert profile.status in {"validated", "approved"}
    assert profile.version_ref == "Workbench alert schema 1.11"
    assert (profile.format.envelope.type, profile.format.body.type) == ("none", "json")
    assert profile.provenance.select == {"alertProvider": "SAE"}
    assert profile.provenance.authored_by.model == "claude-sonnet-5-5"


def test_library_discovery_finds_it():
    found, invalid = loader.discover(LIBRARY)
    assert "trendmicro.vision_one.alert" in found and not invalid


def test_wazuh_has_no_decoder_and_the_note_says_why():
    wazuh = _load().validation["wazuh"]
    assert wazuh.decoders == [] and not wazuh.rules
    assert "no built-in Vision One decoder" in wazuh.note and "json" in wazuh.note


def test_pool_holds_sample_and_synthetic_models():
    profile = _load()
    pool = profile.pools["models"]
    refs = profile.provenance.samples
    assert all(SAMPLE_REF_RE.match(r) for r in refs)
    assert {i.model_extra["model"] for i in pool} == {
        "Credential Dumping via Mimikatz",
        "Suspicious Encoded PowerShell Spawned by Office Application",
    }
    for item in pool:
        assert (item.verified and item.source in refs) or (
            item.synthetic and item.source == "synthetic"
        )
        assert item.model_extra["severity"] in {"high", "critical"}
    powershell = next(i for i in pool if i.model_extra["model"].startswith("Suspicious"))
    assert powershell.source == BUNDLED_REF and powershell.model_extra["score"] == 72


def test_every_line_is_one_json_object_with_the_sample_layout():
    profile = _load()
    lines = render_lines(profile, seed=7, start=START, interval=1.0, count=40)
    assert lines == render_lines(profile, seed=7, start=START, interval=1.0, count=40)
    for line in lines:
        assert "\n" not in line and not line.startswith("<")
        alert = json.loads(line)
        assert list(alert)[:6] == [
            "schemaVersion",
            "id",
            "investigationStatus",
            "workbenchLink",
            "alertProvider",
            "model",
        ]
        assert list(alert)[-3:] == ["description", "matchedRules", "indicators"]
        assert alert["schemaVersion"] == "1.11" and alert["alertProvider"] == "SAE"
        assert isinstance(alert["score"], int) and alert["severity"] in {"high", "critical"}
        assert list(alert["impactScope"]) == [
            "desktopCount",
            "serverCount",
            "accountCount",
            "emailAddressCount",
            "entities",
        ]


def test_timestamps_are_iso_8601_utc():
    for alert in _alerts():
        assert ISO_SECONDS.match(alert["createdDateTime"])
        assert ISO_SECONDS.match(alert["updatedDateTime"])
        assert alert["updatedDateTime"] > alert["createdDateTime"]
        for rule in alert["matchedRules"]:
            for flt in rule["matchedFilters"]:
                assert ISO_MILLIS.match(flt["matchedDateTime"])
                assert flt["matchedDateTime"] < alert["createdDateTime"]
                for event in flt["matchedEvents"]:
                    assert event["matchedDateTime"] == flt["matchedDateTime"]


def test_workbench_link_is_built_from_the_alert_id():
    alerts = _alerts()
    for alert in alerts:
        assert re.fullmatch(r"WB-\d{5}-20261130-\d{5}", alert["id"])
        assert alert["workbenchLink"] == (
            "https://portal.xdr.trendmicro.com/index.html#/workbench?workbenchId=" + alert["id"]
        )
    assert len({a["id"] for a in alerts}) == len(alerts)


def test_entities_and_indicators_name_the_host_user_and_command_line_of_the_activity():
    profile = _load()
    engine = Engine(profile, random.Random(1))
    device = lab_device(profile, random.Random(1))
    host = {"name": "ACME-WS-77", "guid": "11111111-2222-4333-8444-555555555555", "ip": "10.9.8.7"}
    user = {"name": "ACME\\jdoe", "account": "jdoe"}
    activity = process_activity(random.Random(5), user) | {
        "command_line": 'tool.exe /c "x"',
        "image": "C:\\tools\\tool.exe",
        "parent.command_line": "parent.exe",
        "sha1": "AB" * 20,
    }
    alert = json.loads(engine.render(device, activity, START, host=host, user=user).line)
    account, machine = alert["impactScope"]["entities"]
    assert account == {
        "entityType": "account",
        "entityValue": "ACME\\jdoe",
        "entityId": "ACME\\jdoe",
        "relatedEntities": [host["guid"]],
        "relatedIndicatorIds": [],
        "provenance": ["Alert"],
    }
    assert machine["entityType"] == "host"
    assert machine["entityValue"] == {
        "guid": host["guid"],
        "name": "ACME-WS-77",
        "ips": ["10.9.8.7"],
    }
    assert machine["entityId"] == host["guid"] and machine["relatedEntities"] == ["ACME\\jdoe"]
    by_field = {i["field"]: i["value"] for i in alert["indicators"]}
    assert by_field == {
        "objectCmd": 'tool.exe /c "x"',
        "processCmd": "parent.exe",
        "objectFilePath": "C:\\tools\\tool.exe",
        "objectFileHashSha1": "AB" * 20,
    }
    ids = [i["id"] for i in alert["indicators"]]
    assert ids == machine["relatedIndicatorIds"] == [1, 2, 3, 4]
    filter_ids = {f["id"] for r in alert["matchedRules"] for f in r["matchedFilters"]}
    assert {i["filterIds"][0] for i in alert["indicators"]} <= filter_ids
    assert alert["impactScope"]["desktopCount"] == 1 and alert["impactScope"]["accountCount"] == 1


def test_detect_picks_the_model_and_its_matching_pool_values():
    profile = _load()
    engine = Engine(profile, random.Random(2))
    device = lab_device(profile, random.Random(2))
    host, user = LabEntities(1).pick(0)
    for detect, score, mitre in [
        ("Credential Dumping via Mimikatz", 70, ["V9.T1003.001"]),
        (
            "Suspicious Encoded PowerShell Spawned by Office Application",
            72,
            ["V9.T1059.001", "V9.T1027"],
        ),
    ]:
        alert = json.loads(
            engine.render(device, {"detect": detect}, START, host=host, user=user).line
        )
        assert alert["model"] == detect and alert["score"] == score
        assert alert["matchedRules"][0]["matchedFilters"][0]["mitreTechniqueIds"] == mitre


def test_fire_alerts_use_lab_hosts_and_the_process_of_the_same_run():
    alerts = _alerts(count=30)
    entities = LabEntities(7)
    names = {h["name"] for h in entities.hosts}
    for alert in alerts:
        host = alert["impactScope"]["entities"][1]["entityValue"]
        assert host["name"] in names and host["ips"][0].startswith("10.20.")
        commands = {i["field"]: i["value"] for i in alert["indicators"]}
        if alert["model"].startswith("Suspicious Encoded"):
            assert commands["objectCmd"].startswith("powershell.exe -NoP -W Hidden -Enc ")
        else:
            assert "sekurlsa::logonpasswords" in commands["objectCmd"]
    assert {a["model"] for a in alerts} == {p["model"] for p in _pools()}


def _pools() -> list[dict]:
    return [i.model_extra for i in _load().pools["models"]]


def test_shape_check_against_the_bundled_sample():
    """The Elastic samples are not available in tests; the repo's own sample is.

    The bundled sample is the PowerShell alert, whose matched events all have a `type`; the
    Mimikatz model (from an Elastic line) has none, so it is left out of this check.
    """
    profile = _load()
    provenance = profile.provenance.model_copy(update={"samples": [BUNDLED_REF]})
    pool = [i for i in profile.pools["models"] if i.source == BUNDLED_REF]
    # one model left, so the activity's `detect` must not filter the pool
    fields = [
        f.model_copy(update={"match": {}}) if f.name == "model" else f for f in profile.fields
    ]
    local = profile.model_copy(
        update={"provenance": provenance, "pools": {"models": pool}, "fields": fields}
    )
    result = check_shape(local, "alert.yaml", ROOT / "no-such-samples-dir")
    assert result.passed and result.samples[0].selected == 1


def test_bundled_sample_is_one_json_line_with_the_same_top_level_layout():
    lines = BUNDLED.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert list(json.loads(lines[0])) == list(_alerts(1)[0])
