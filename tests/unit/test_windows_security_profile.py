"""The Windows Security XML profile shipped in the repo library."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest

from synthlog.env.lab_default import LabEntities
from synthlog.pipeline.fire import render_lines
from synthlog.profiles import loader
from synthlog.profiles.schema import SAMPLE_REF_RE, check_references
from synthlog.validate.parsers.xml import parse_xml
from synthlog.validate.shape import check_shape

ROOT = Path(__file__).parents[2]
LIBRARY = ROOT / "profiles"
FILE = LIBRARY / "microsoft" / "windows" / "security.yaml"
BUNDLED = ROOT / "samples" / "windows" / "security"
START = datetime(2026, 11, 30, 7, 0, tzinfo=UTC)
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
SEVEN = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z$")
# the Elastic reference of the profile; a test copy of it is written by `_samples`
ELASTIC_PATH = (
    "packages/windows/data_stream/forwarded/_dev/test/pipeline/"
    "test-security-windows2012r2-logon.json"
)


def _load():
    return loader.load_file(FILE)


def _lines(count: int = 300, seed: int = 7) -> list[str]:
    return render_lines(_load(), seed=seed, start=START, interval=1.0, count=count)


def _event(line: str) -> dict:
    root = ET.fromstring(line)
    system = {c.tag.rpartition("}")[2]: c for c in root.find("e:System", NS)}
    return {
        "id": system["EventID"].text,
        "system": list(system),
        "data": [(d.get("Name"), d.text or "") for d in root.findall("e:EventData/e:Data", NS)],
        "root": root,
    }


def _original(name: str) -> dict:
    data = json.loads((BUNDLED / name).read_text(encoding="utf-8"))
    return _event(data["events"][0]["event"]["original"])


def test_profile_loads_and_references_are_consistent():
    profile = _load()
    assert profile.id == "microsoft.windows.security" and profile.revision == 6
    assert not check_references(profile)
    assert profile.status in {"draft", "validated", "approved"}
    assert (profile.provenance.reviewed_by is None) == (profile.status != "approved")
    level = next(f for f in profile.fields if f.name == "System.Level")
    assert level.const == 0  # Security audit events are Level 0 (LogAlways)
    assert not any("System.Level" in (e.set or {}) for e in profile.event_types)
    assert profile.version_ref and "2012 R2" in profile.version_ref
    assert (profile.format.envelope.type, profile.format.body.type) == ("none", "xml")
    assert profile.representation_names == ["xml", "wazuh_eventchannel"]
    assert all(SAMPLE_REF_RE.match(r) for r in profile.provenance.samples)
    assert profile.provenance.authored_by.model == "claude-sonnet-5-5"


def test_library_discovery_finds_it_and_it_names_the_wazuh_expectation():
    found, invalid = loader.discover(LIBRARY)
    assert "microsoft.windows.security" in found and not invalid
    wazuh = _load().validation["wazuh"]
    assert wazuh.decoders == ["json"] and wazuh.representation == "wazuh_eventchannel"
    assert set(wazuh.rules) == {"4624", "4625", "4672", "4720"}
    assert wazuh.rules_check == "definition" and "win.system.eventID" in wazuh.fields


def test_every_event_type_renders_one_well_formed_line():
    seen = Counter()
    for line in _lines():
        assert "\n" not in line and line.startswith("<Event xmlns='http://schemas.")
        seen[_event(line)["id"]] += 1
    assert set(seen) == {"4624", "4625", "4648", "4672", "4720"}


def test_system_section_and_item_names_follow_the_bundled_originals_exactly():
    originals = {
        "4648": _original("4648-explicit-credentials.json"),
        "4672": _original("4672-special-privileges.json"),
        "4720": _original("4720-user-created.json"),
    }
    done = set()
    for line in _lines():
        event = _event(line)
        if event["id"] in originals:
            want = originals[event["id"]]
            assert event["system"] == want["system"]
            assert [n for n, _ in event["data"]] == [n for n, _ in want["data"]]
            done.add(event["id"])
    assert done == set(originals)


def test_privilege_list_is_the_one_in_the_sample_with_line_breaks_escaped():
    want = dict(_original("4672-special-privileges.json")["data"])["PrivilegeList"]
    assert "\n" in want
    for line in _lines():
        if "<EventID>4672<" in line:
            assert "&#xA;" in line
            assert dict(_event(line)["data"])["PrivilegeList"] == want


def test_timestamps_have_seven_fraction_digits_and_record_ids_count_up():
    ids = []
    for line in _lines(40):
        root = _event(line)["root"]
        assert SEVEN.match(root.find("e:System/e:TimeCreated", NS).get("SystemTime"))
        ids.append(int(root.find("e:System/e:EventRecordID", NS).text))
    assert ids == list(range(48211, 48211 + 40))


def test_events_use_the_lab_hosts_users_and_sids():
    entities = LabEntities(7)
    fqdns = {h["fqdn"] for h in entities.hosts}
    sids = {u["sid"] for u in entities.users}
    admin = entities.users[0]
    for line in _lines():
        event = _event(line)
        data = dict(event["data"])
        assert event["root"].find("e:System/e:Computer", NS).text in fqdns
        assert "EXAMPLECORP" in line
        if event["id"] == "4648":
            assert data["SubjectUserSid"] in sids and data["TargetUserName"] == "it.admin"
        if event["id"] in ("4672", "4720"):
            assert data["SubjectUserSid"] == admin["admin_sid"]
            assert data["SubjectUserName"] == "it.admin"
        if event["id"] == "4720":
            assert data["SamAccountName"] == data["TargetUserName"]
            assert re.fullmatch(r"S-1-5-21-\d+-\d+-\d+-\d{4}", data["TargetSid"])
        if event["id"] == "4624" and data["LogonType"] in ("2", "3", "10"):
            assert data["TargetUserSid"] in sids


def test_each_user_has_one_sid_and_each_host_one_machine_sid():
    by_user: dict[str, set[str]] = {}
    for line in _lines(600):
        data = dict(_event(line)["data"])
        if "TargetUserSid" in data and data.get("TargetUserSid") != "S-1-0-0":
            by_user.setdefault(data["TargetUserName"], set()).add(data["TargetUserSid"])
    assert by_user and all(len(v) == 1 for v in by_user.values())


def test_logon_types_come_from_the_samples():
    types = Counter()
    for line in _lines(400):
        event = _event(line)
        if event["id"] == "4624":
            types[dict(event["data"])["LogonType"]] += 1
    assert set(types) == {"2", "3", "10"}


def test_failed_logon_codes_and_what_is_verified():
    pool = _load().pools["logon_failures"]
    by_sub = {i.model_extra["sub_status"]: i for i in pool}
    for sub in ("0xc0000064", "0xc000006a"):  # both read on the 4625 page of Microsoft Learn
        assert by_sub[sub].verified and by_sub[sub].source.startswith("Microsoft Learn")
    assert {i.model_extra["status"] for i in pool} == {"0xc000006d"}
    seen = set()
    for line in _lines(300):
        event = _event(line)
        if event["id"] == "4625":
            data = dict(event["data"])
            seen.add((data["Status"], data["SubStatus"], data["FailureReason"]))
            assert "0x8010000000000000" in line and "<Task>12546</Task>" in line
    assert seen == {("0xc000006d", "0xc0000064", "%%2313"), ("0xc000006d", "0xc000006a", "%%2313")}


def test_4624_version_matches_the_2012_r2_sample_and_others_are_zero():
    versions = {}
    for line in _lines():
        event = _event(line)
        versions[event["id"]] = event["root"].find("e:System/e:Version", NS).text
    assert versions == {"4624": "1", "4625": "0", "4648": "0", "4672": "0", "4720": "0"}


def test_output_is_stable_for_a_seed():
    assert _lines(50) == _lines(50)
    assert _lines(50, seed=8) != _lines(50)


# --- shape check -------------------------------------------------------------------------------


def _winlogbeat(event_id: int, data: dict[str, str], **winlog) -> dict:
    """A Winlogbeat event without `event.original`, shaped like the Elastic test files."""
    return {
        "event": {"code": event_id, "provider": "Microsoft-Windows-Security-Auditing"},
        "winlog": {
            "event_id": event_id,
            "version": 1 if event_id == 4624 else 0,
            "opcode": "Info",
            "level": "information",
            "provider_name": "Microsoft-Windows-Security-Auditing",
            "provider_guid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
            "channel": "Security",
            "computer_name": "FIN-LT-0231",
            "record_id": 1535,
            "time_created": "2026-11-30T03:10:05.186Z",
            "process": {"pid": 516, "thread": {"id": 536}},
            "keywords": ["Audit Failure" if event_id == 4625 else "Audit Success"],
            "event_data": dict(reversed(list(data.items()))),
            **winlog,
        },
    }


def _logon(**changes: str) -> dict[str, str]:
    data = {
        "SubjectUserSid": "S-1-5-18",
        "SubjectUserName": "FIN-LT-0231$",
        "SubjectDomainName": "EXAMPLECORP",
        "SubjectLogonId": "0x3e7",
        "TargetUserSid": "S-1-5-21-1-2-3-1104",
        "TargetUserName": "finance.user01",
        "TargetDomainName": "EXAMPLECORP",
        "TargetLogonId": "0x1008e",
        "LogonType": "2",
        "LogonProcessName": "User32 ",
        "AuthenticationPackageName": "Negotiate",
        "WorkstationName": "FIN-LT-0231",
        "LogonGuid": "{00000000-0000-0000-0000-000000000000}",
        "TransmittedServices": "-",
        "LmPackageName": "-",
        "KeyLength": "0",
        "ProcessId": "0x1c0",
        "ProcessName": "C:\\Windows\\System32\\winlogon.exe",
        "IpAddress": "-",
        "IpPort": "-",
        "ImpersonationLevel": "%%1833",
    }
    data.update(changes)
    return data


def _failed(**changes: str) -> dict[str, str]:
    data = {
        "SubjectUserSid": "S-1-0-0",
        "SubjectUserName": "-",
        "SubjectDomainName": "-",
        "SubjectLogonId": "0x0",
        "TargetUserSid": "S-1-0-0",
        "TargetUserName": "administrator",
        "TargetDomainName": "EXAMPLECORP",
        "Status": "0xc000006d",
        "FailureReason": "%%2313",
        "SubStatus": "0xc0000064",
        "LogonType": "3",
        "LogonProcessName": "NtLmSsp ",
        "AuthenticationPackageName": "NTLM",
        "WorkstationName": "WS-01",
        "TransmittedServices": "-",
        "LmPackageName": "-",
        "KeyLength": "0",
        "ProcessId": "0x0",
        "ProcessName": "-",
        "IpAddress": "::1",
        "IpPort": "0",
    }
    data.update(changes)
    return data


@pytest.fixture
def samples(tmp_path, synthlog_home):
    """A samples folder with a test copy of the Elastic file (own values, same structure)."""
    folder = tmp_path / "samples"
    target = folder / "elastic-integrations" / "7500e6561f49711a3e801cfc60e8dc80d80f8e4a"
    path = target / ELASTIC_PATH
    path.parent.mkdir(parents=True)
    events = [
        _winlogbeat(4624, _logon()),
        _winlogbeat(4624, _logon(LogonType="3", IpAddress="10.20.31.45", IpPort="54321")),
        _winlogbeat(4625, _failed()),
    ]
    path.write_text(json.dumps({"events": events}, indent=4), encoding="utf-8")
    synthlog_home.mkdir(parents=True, exist_ok=True)
    return folder


def test_shape_check_passes_against_bundled_xml_and_winlogbeat_structure(samples):
    result = check_shape(_load(), str(FILE), samples)
    assert result.passed and not result.issues and not result.warnings
    assert [(u.lines, u.selected) for u in result.samples] == [(3, 3), (1, 1), (1, 1), (1, 1)]


def test_shape_check_fails_when_a_4624_item_is_missing_in_the_rendering(samples):
    profile = _load()
    profile.fields = [f for f in profile.fields if f.name != "e4624.LogonGuid"]
    with pytest.raises(Exception) as exc:  # ValidationFailed
        check_shape(profile, str(FILE), samples)
    issues = {(i["kind"], i["key"]) for i in exc.value.data["issues"]}
    assert ("missing_key", "4624:EventData.LogonGuid") in issues


def test_pair_parser_reads_a_rendered_line():
    pairs = parse_xml(_lines(1)[0])
    assert pairs[0].key == "System.Provider.Name" and pairs[-1].key.startswith("EventData.")
