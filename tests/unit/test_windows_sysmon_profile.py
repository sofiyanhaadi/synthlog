"""The Sysmon XML profile shipped in the repo library (events 1, 3 and 11), and its message
templates in the `wazuh_eventchannel` representation."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from xml.sax.saxutils import escape

from synthlog.env.lab_default import LabEntities
from synthlog.pipeline.fire import render_lines
from synthlog.profiles import loader
from synthlog.profiles.schema import SAMPLE_REF_RE, check_references
from synthlog.validate.shape import check_shape

ROOT = Path(__file__).parents[2]
LIBRARY = ROOT / "profiles"
FILE = LIBRARY / "microsoft" / "windows" / "sysmon.yaml"
TEMPLATES = ROOT / "src" / "synthlog" / "data" / "windows_messages.json"
START = datetime(2026, 11, 30, 7, 0, tzinfo=UTC)
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
PROVIDER = "Microsoft-Windows-Sysmon"
SEVEN = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z$")
UTC_TIME = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}$")  # three digits, as Sysmon
GUID = re.compile(r"^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$")
PORT_NAMES = {"443": "https", "80": "http", "22": "ssh", "3389": "ms-wbt-server"}
# the Elastic reference of the profile; a test copy of it is written by `samples`
ELASTIC_PATH = "packages/windows/data_stream/sysmon_operational/_dev/test/pipeline/test-events.json"
VERSIONS = {"1": "5", "3": "5", "11": "2"}


def _load():
    return loader.load_file(FILE)


def _lines(count: int = 300, seed: int = 7) -> list[str]:
    return render_lines(_load(), seed=seed, start=START, interval=1.0, count=count)


def _wazuh(count: int = 300, seed: int = 7) -> list[dict]:
    lines = render_lines(
        _load(),
        seed=seed,
        start=START,
        interval=1.0,
        count=count,
        representation="wazuh_eventchannel",
    )
    return [json.loads(line)["win"] for line in lines]


def _event(line: str) -> dict:
    root = ET.fromstring(line)
    return {
        "id": root.find("e:System/e:EventID", NS).text,
        "root": root,
        "data": [(d.get("Name"), d.text or "") for d in root.findall("e:EventData/e:Data", NS)],
    }


def _template_names(event_id: str) -> list[str]:
    """The EventData names of an event, in the order of its stored message template."""
    template = json.loads(TEMPLATES.read_text(encoding="utf-8"))[PROVIDER]["messages"]
    text = template[event_id][VERSIONS[event_id]]
    return re.findall(r"^(\w+): %\d+", text, flags=re.MULTILINE)


def _original(event_id: int, data: dict[str, str]) -> str:
    """The raw XML of an event, as Sysmon writes it (`event.original` of a Winlogbeat event)."""
    items = "".join(f"<Data Name='{name}'>{escape(value)}</Data>" for name, value in data.items())
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        f"<Provider Name='{PROVIDER}' Guid='{{5770385f-c22a-43e0-bf4c-06f5698ffbd9}}'/>"
        f"<EventID>{event_id}</EventID><Version>{VERSIONS[str(event_id)]}</Version>"
        f"<Level>4</Level><Task>{event_id}</Task><Opcode>0</Opcode>"
        "<Keywords>0x8000000000000000</Keywords>"
        "<TimeCreated SystemTime='2026-11-30T03:14:02.0000000Z'/>"
        "<EventRecordID>48215</EventRecordID>"
        "<Correlation/><Execution ProcessID='3120' ThreadID='4012'/>"
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        "<Computer>FIN-LT-0231.corp.example.com</Computer>"
        "<Security UserID='S-1-5-18'/></System>"
        f"<EventData>{items}</EventData></Event>"
    )


def _winlogbeat(event_id: int, data: dict[str, str]) -> dict:
    """A Winlogbeat event with `event.original` and the `winlog` fields of the Elastic files."""
    return {
        "event": {
            "code": event_id,
            "provider": PROVIDER,
            "original": _original(event_id, data),
        },
        "winlog": {
            "event_id": event_id,
            "version": int(VERSIONS[str(event_id)]),
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer_name": "FIN-LT-0231.corp.example.com",
            "event_data": dict(data),
        },
    }


def _process(**changes: str) -> dict[str, str]:
    data = {
        "RuleName": "-",
        "UtcTime": "2026-11-30 03:14:02.000",
        "ProcessGuid": "{5b522f6f-77ae-6f2b-0001-000000001a00}",
        "ProcessId": "7412",
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "FileVersion": "10.0.17763.1 (WinBuild.160101.0800)",
        "Description": "Windows Command Processor",
        "Product": "Microsoft Windows Operating System",
        "Company": "Microsoft Corporation",
        "OriginalFileName": "Cmd.Exe",
        "CommandLine": "cmd.exe /c whoami",
        "CurrentDirectory": "C:\\Windows\\system32\\",
        "User": "EXAMPLECORP\\it.admin",
        "LogonGuid": "{00000000-0000-0000-0000-000000000000}",
        "LogonId": "0x2c9e7",
        "TerminalSessionId": "1",
        "IntegrityLevel": "Medium",
        "Hashes": "SHA1=AC93C3B38E57A2715572933DBCB2A1C2892DBC5E",
        "ParentProcessGuid": "{5b522f6f-77ae-6f2b-0001-000000001a01}",
        "ParentProcessId": "2912",
        "ParentImage": "C:\\Windows\\explorer.exe",
        "ParentCommandLine": "C:\\Windows\\Explorer.EXE",
        "ParentUser": "EXAMPLECORP\\it.admin",
    }
    data.update(changes)
    return data


def _network(**changes: str) -> dict[str, str]:
    data = {
        "RuleName": "",
        "UtcTime": "2026-11-30 03:14:03.000",
        "ProcessGuid": "{5b522f6f-77ae-6f2b-0001-000000001a02}",
        "ProcessId": "4112",
        "Image": "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
        "User": "EXAMPLECORP\\it.admin",
        "Protocol": "tcp",
        "Initiated": "true",
        "SourceIsIpv6": "false",
        "SourceIp": "10.20.31.45",
        "SourceHostname": "",
        "SourcePort": "54321",
        "SourcePortName": "",
        "DestinationIsIpv6": "false",
        "DestinationIp": "89.160.20.156",
        "DestinationHostname": "",
        "DestinationPort": "443",
        "DestinationPortName": "https",
    }
    data.update(changes)
    return data


def _file(**changes: str) -> dict[str, str]:
    data = {
        "RuleName": "-",
        "UtcTime": "2026-11-30 03:14:02.000",
        "ProcessGuid": "{5b522f6f-77ae-6f2b-0001-000000001a00}",
        "ProcessId": "7412",
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "TargetFilename": "C:\\ProgramData\\Updater\\upd.exe",
        "CreationUtcTime": "2026-11-30 03:14:02.000",
        "User": "EXAMPLECORP\\it.admin",
    }
    data.update(changes)
    return data


def _samples(tmp_path: Path, synthlog_home) -> Path:
    """A samples folder with a test copy of the Elastic file (own values, same structure)."""
    folder = tmp_path / "samples"
    target = folder / "elastic-integrations" / "7500e6561f49711a3e801cfc60e8dc80d80f8e4a"
    path = target / ELASTIC_PATH
    path.parent.mkdir(parents=True)
    events = [
        _winlogbeat(1, _process()),
        _winlogbeat(1, _process(Image="C:\\Windows\\System32\\notepad.exe")),
        _winlogbeat(3, _network()),
        _winlogbeat(
            3, _network(Protocol="udp", DestinationPort="53", DestinationPortName="domain")
        ),
    ]
    path.write_text(json.dumps({"events": events}, indent=4), encoding="utf-8")
    synthlog_home.mkdir(parents=True, exist_ok=True)
    return folder


# --- profile and library -----------------------------------------------------------------------


def test_profile_loads_and_references_are_consistent():
    profile = _load()
    assert profile.id == "microsoft.windows.sysmon" and profile.revision == 3
    assert not check_references(profile)
    assert profile.status in {"draft", "validated", "approved"}
    assert profile.log_type == "sysmon"
    assert (profile.format.envelope.type, profile.format.body.type) == ("none", "xml")
    assert profile.representation_names == ["xml", "wazuh_eventchannel"]
    assert all(SAMPLE_REF_RE.match(r) for r in profile.provenance.samples)
    assert profile.provenance.authored_by.model == "claude-haiku-5-5"
    # approval is the user's step: a reviewer appears only together with status approved
    assert (profile.provenance.reviewed_by is None) == (profile.status != "approved")


def test_library_discovery_finds_it_and_the_wazuh_expectation_is_set():
    found, invalid = loader.discover(LIBRARY)
    assert "microsoft.windows.sysmon" in found and not invalid
    wazuh = _load().validation["wazuh"]
    assert wazuh.decoders == ["json"] and wazuh.representation == "wazuh_eventchannel"
    assert set(wazuh.rules) == {"1", "3", "11"}
    assert wazuh.rules_check == "definition"
    assert {"win.system.eventID", "win.system.channel", "win.eventdata.image"} <= set(wazuh.fields)


# --- XML body ----------------------------------------------------------------------------------


def test_every_event_type_renders_one_well_formed_line_with_the_sysmon_system_section():
    seen = Counter()
    for line in _lines():
        assert "\n" not in line and line.startswith("<Event xmlns='http://schemas.")
        event = _event(line)
        root = event["root"]
        system = root.find("e:System", NS)
        assert system.find("e:Provider", NS).get("Name") == PROVIDER
        assert system.find("e:Provider", NS).get("Guid") == "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"
        assert system.find("e:Channel", NS).text == "Microsoft-Windows-Sysmon/Operational"
        assert system.find("e:Security", NS).get("UserID") == "S-1-5-18"
        assert system.find("e:Version", NS).text == VERSIONS[event["id"]]
        assert system.find("e:Task", NS).text == event["id"]  # Task equals the event ID
        seen[event["id"]] += 1
    assert set(seen) == {"1", "3", "11"}


def test_event_data_names_are_the_stored_template_names_in_order():
    for line in _lines():
        event = _event(line)
        assert [n for n, _ in event["data"]] == _template_names(event["id"])
    assert len(_template_names("1")) == 23 and len(_template_names("3")) == 18
    assert len(_template_names("11")) == 8


def test_timestamps_and_record_ids():
    ids = []
    for line in _lines(40):
        root = _event(line)["root"]
        assert SEVEN.match(root.find("e:System/e:TimeCreated", NS).get("SystemTime"))
        ids.append(int(root.find("e:System/e:EventRecordID", NS).text))
    assert ids == list(range(48215, 48215 + 40))
    for name, value in _event(_lines(1)[0])["data"]:
        if name == "UtcTime":
            assert UTC_TIME.match(value)


def test_process_create_fields_follow_the_activity_image():
    kinds = Counter()
    for line in _lines(400):
        event = _event(line)
        if event["id"] != "1":
            continue
        data = dict(event["data"])
        assert GUID.match(data["ProcessGuid"]) and GUID.match(data["ParentProcessGuid"])
        assert re.fullmatch(r"SHA1=[0-9A-F]{40}", data["Hashes"])
        assert re.fullmatch(r"0x[0-9a-f]{1,5}", data["LogonId"])
        assert data["ParentUser"] == data["User"]
        if data["Image"].endswith("powershell.exe"):
            kinds["encoded"] += 1
            assert data["CommandLine"].startswith("powershell.exe -NoP -W Hidden -Enc ")
            assert data["ParentImage"].endswith("WINWORD.EXE")
            assert (data["IntegrityLevel"], data["FileVersion"][:4]) == ("Medium", "10.0")
        elif data["Image"].endswith("mimikatz.exe"):
            kinds["mimikatz"] += 1
            assert data["CommandLine"].startswith("mimikatz.exe ")
            assert data["ParentImage"].endswith("cmd.exe")
            assert (data["IntegrityLevel"], data["Product"]) == ("High", "-")
    assert set(kinds) == {"encoded", "mimikatz"}


def test_network_connect_uses_the_host_and_the_activity_destination():
    entities = LabEntities(7)
    ips = {h["fqdn"]: h["ip"] for h in entities.hosts}
    counts = Counter()
    for line in _lines(400):
        event = _event(line)
        if event["id"] != "3":
            continue
        data = dict(event["data"])
        assert data["SourceIp"] == ips[event["root"].find("e:System/e:Computer", NS).text]
        assert data["Protocol"] == "tcp" and data["Initiated"] == "true"
        assert data["DestinationPortName"] == PORT_NAMES[data["DestinationPort"]]
        counts[data["DestinationPort"]] += 1
    assert set(counts) == set(PORT_NAMES)


def test_file_create_writes_under_the_users_profile_of_the_event_user():
    for line in _lines(300):
        event = _event(line)
        if event["id"] != "11":
            continue
        data = dict(event["data"])
        account = data["User"].split("\\", 1)[1]
        assert data["TargetFilename"].startswith(f"C:\\Users\\{account}\\")
        assert data["CreationUtcTime"] == data["UtcTime"]


def test_output_is_stable_for_a_seed():
    assert _lines(50) == _lines(50)
    assert _lines(50, seed=8) != _lines(50)


# --- wazuh_eventchannel body -------------------------------------------------------------------


def test_wazuh_messages_are_the_three_templates_with_their_values():
    heads = {
        "1": '"Process Create:\r\nRuleName: -\r\nUtcTime: ',
        "3": '"Network connection detected:\r\nRuleName: \r\nUtcTime: ',
        "11": '"File created:\r\nRuleName: -\r\nUtcTime: ',
    }
    seen = set()
    for win in _wazuh(120):
        eid = win["system"]["eventID"]
        seen.add(eid)
        message = win["system"]["message"]
        assert message.startswith(heads[eid]), message[:80]
        assert not re.search(r"%\d", message)  # every placeholder was filled
        assert f"Image: {win['eventdata']['image']}\r\n" in message
    assert seen == {"1", "3", "11"}


def test_wazuh_message_keeps_the_positions_of_the_eventdata_values():
    for win in _wazuh(120):
        if win["system"]["eventID"] != "1":
            continue
        message = win["system"]["message"]
        assert f'ParentUser: {win["eventdata"]["parentUser"]}"' in message
        assert f"ParentCommandLine: {win['eventdata']['parentCommandLine']}\r\n" in message
        break
    else:  # pragma: no cover - 120 events always include a process create
        raise AssertionError("no process create in the sample")


def test_wazuh_system_keys_have_no_security_user_key_and_severity_is_information():
    for win in _wazuh(60):
        assert list(win["system"])[-2:] == ["severityValue", "message"]
        assert "userID" not in win["system"] and "security" not in win["system"]
        assert win["system"]["severityValue"] == "INFORMATION"


# --- shape check -------------------------------------------------------------------------------


def test_shape_check_passes_against_the_elastic_structure_and_the_bundled_11(
    tmp_path, synthlog_home
):
    samples = _samples(tmp_path, synthlog_home)
    result = check_shape(_load(), str(FILE), samples)
    assert result.passed and not result.issues
