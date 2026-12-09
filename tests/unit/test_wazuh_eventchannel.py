"""The `wazuh_eventchannel` representation: keys, values, message templates, samples, and the
Wazuh adapter for Windows (mock API only; no Wazuh file is used)."""

from __future__ import annotations

import base64
import copy
import importlib.util
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import ValidationFailed
from synthlog.pipeline.fire import render_events
from synthlog.profiles import loader
from synthlog.render.formats import wazuh_eventchannel as wec
from synthlog.render.formats.xml import XmlItem
from synthlog.validate.shape import check_shape
from synthlog.validate.targets import wazuh

ROOT = Path(__file__).parents[2]
FILE = ROOT / "profiles" / "microsoft" / "windows" / "security.yaml"
SAMPLES = ROOT / "samples" / "windows" / "wazuh_eventchannel" / "security.jsonl"
START = datetime(2026, 11, 30, 7, 0, tzinfo=UTC)
REP = "wazuh_eventchannel"
SYSTEM_KEYS = [
    "providerName", "providerGuid", "eventID", "version", "level", "task", "opcode", "keywords",
    "systemTime", "eventRecordID", "processID", "threadID", "channel", "computer",
    "severityValue", "message",
]  # fmt: skip
runner = CliRunner()


def _profile():
    return loader.load_file(FILE)


def _events(count: int = 300, seed: int = 7, rep: str = REP):
    _, stream = render_events(
        _profile(), seed=seed, start=START, interval=1.0, count=count, representation=rep
    )
    return list(stream)


def _first(event_type: str) -> dict:
    return json.loads(next(e.line for e in _events() if e.event_type == event_type))["win"]


def _sample_events() -> list[dict]:
    return [json.loads(line)["win"] for line in SAMPLES.read_text("utf-8").splitlines()]


# --- keys and values ---------------------------------------------------------------------------


def test_a_line_is_one_compact_json_object_with_the_agent_key_order():
    for event in _events(80):
        assert "\n" not in event.line and event.line.startswith('{"win":{"system":{"providerName"')
        win = json.loads(event.line)["win"]
        assert list(win) == ["system", "eventdata"]
        assert list(win["system"]) == SYSTEM_KEYS
        assert all(isinstance(v, str) for v in win["system"].values())
        assert all(isinstance(v, str) for v in win["eventdata"].values())


def test_eventdata_keys_are_the_data_names_with_the_first_letter_lowercased():
    win = _first("logon_interactive")
    assert list(win["eventdata"]) == [
        "subjectUserSid", "subjectUserName", "subjectDomainName", "subjectLogonId",
        "targetUserSid", "targetUserName", "targetDomainName", "targetLogonId", "logonType",
        "logonProcessName", "authenticationPackageName", "workstationName", "logonGuid",
        "transmittedServices", "lmPackageName", "keyLength", "processId", "processName",
        "ipAddress", "ipPort", "impersonationLevel",
    ]  # fmt: skip
    assert win["eventdata"]["logonType"] == "2" and win["eventdata"]["ipAddress"] == "-"
    assert win["eventdata"]["impersonationLevel"] == "%%1833"  # the raw value is not resolved


def test_same_events_as_the_xml_representation_with_the_same_seed():
    xml = _events(120, rep="xml")
    wazuh_form = _events(120)
    assert [e.event_type for e in xml] == [e.event_type for e in wazuh_form]
    for a, b in zip(xml, wazuh_form, strict=True):
        win = json.loads(b.line)["win"]
        assert f"<EventID>{win['system']['eventID']}</EventID>" in a.line
        assert f"SystemTime='{win['system']['systemTime']}'" in a.line
        for key in win["eventdata"]:
            name = key[0].upper() + key[1:]
            assert f"<Data Name='{name}'" in a.line


def test_system_values_keep_the_windows_formats():
    system = _first("logon_interactive")["system"]
    assert system["eventID"] == "4624" and system["version"] == "1" and system["level"] == "0"
    assert system["providerGuid"] == "{54849625-5478-4994-A5BA-3E3B0328C30D}"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z", system["systemTime"])
    assert system["keywords"] == "0x8020000000000000" and system["channel"] == "Security"


def test_severity_value_follows_the_wazuh_decoder():
    assert wec.severity_value("0x8020000000000000", "0") == "AUDIT_SUCCESS"
    assert wec.severity_value("0x8010000000000000", "0") == "AUDIT_FAILURE"
    assert wec.severity_value("0x8000000000000000", "0") == "UNKNOWN"  # level 0, no audit bit
    # the audit bits count only at level 0
    assert wec.severity_value("0x8020000000000000", "4") == "INFORMATION"
    assert wec.severity_value("0x8010000000000000", "2") == "ERROR"
    assert wec.severity_value("0x8000000000000000", "1") == "CRITICAL"
    assert wec.severity_value("0x8000000000000000", "5") == "VERBOSE"
    assert wec.severity_value("0x8000000000000000", "9") == "UNKNOWN"
    assert wec.severity_value("0x8000000000000000", "4") == "INFORMATION"
    assert wec.severity_value("0x8000000000000000", "2") == "ERROR"
    assert wec.severity_value("0x8000000000000000", "3") == "WARNING"
    assert wec.severity_value(None, None) == "INFORMATION"
    assert _first("logon_failed_unknown_user")["system"]["severityValue"] == "AUDIT_FAILURE"
    assert _first("user_created")["system"]["severityValue"] == "AUDIT_SUCCESS"


def test_empty_eventdata_values_are_left_out_and_non_ascii_is_written_as_is():
    items = [
        XmlItem("System.Provider.Name", "P"),
        XmlItem("System.EventID", 1),
        XmlItem("System.Channel", "C"),
        XmlItem("System.Computer", "H"),
        XmlItem("e1.Empty", ""),
        XmlItem("e1.Missing", None),
        XmlItem("e1.UserName", "Zoë"),
    ]
    body = _profile().representations[0].body
    win = json.loads(wec.format_wazuh_eventchannel(body, items))["win"]
    assert win["eventdata"] == {"userName": "Zoë"}
    assert "message" not in win["system"]  # no template for provider P
    assert win["system"]["severityValue"] == "INFORMATION"


def test_json_key_of_a_profile_field():
    assert wec.key_of("System.Execution.ProcessID") == "win.system.processID"
    assert wec.key_of("System.Provider.Name") == "win.system.providerName"
    assert wec.key_of("e4624.SubjectUserSid") == "win.eventdata.subjectUserSid"
    assert wec.key_of("System.Correlation.ActivityID") == ""


# --- message templates -------------------------------------------------------------------------


@pytest.fixture
def templates(monkeypatch):
    data = {
        "Prov": {
            "messages": {"7": {"0": "A %2 b %1.\nLine\t%3 %9!", "1": "v1 %1"}},
            "parameters": {"2313": "Bad password.", "1793": "<value not set>"},
        }
    }
    monkeypatch.setattr(wec, "_messages", lambda: data)
    return data


def test_message_replaces_percent_n_by_the_nth_value_in_eventdata_order(templates):
    text = wec.message_text("Prov", "7", "0", ["one", "two", "three"])
    assert text == "A two b one.\r\nLine\tthree !"  # %9 has no value: empty
    assert wec.message_text("Prov", "7", "1", ["x"]) == "v1 x"


def test_message_resolves_parameter_references_in_values_in_one_pass(templates):
    values = ["%%2313", "\n\t%%1793\n\t%%9999", "%%1793%1"]
    text = wec.message_text("Prov", "7", "0", values)
    want = "A \r\n\t<value not set>\r\n\t%%9999 b Bad password..\r\nLine\t<value not set>%1 !"
    assert text == want


def test_message_is_none_without_a_template_for_provider_event_or_version(templates):
    assert wec.message_text("Other", "7", "0", []) is None
    assert wec.message_text("Prov", "8", "0", []) is None
    assert wec.message_text("Prov", "7", "5", []) is None


def test_4625_message_has_each_value_next_to_its_label():
    message = _first("logon_failed_bad_password")["system"]["message"]
    assert message.startswith('"An account failed to log on.\r\n\r\nSubject:\r\n')
    assert message.endswith('was requested."')
    for label, value in [
        ("Status:\t\t\t", "0xc000006d"),
        ("Sub Status:\t\t", "0xc000006a"),
        ("Failure Reason:\t\t", "Unknown user name or bad password."),
        ("Logon Type:\t\t\t", "3"),
        ("Source Port:\t\t", None),
    ]:
        assert label in message
        if value:
            assert f"{label}{value}\r\n" in message
    assert "%" not in message


def test_4624_message_keeps_positions_when_the_workstation_item_is_left_out():
    event = next(
        json.loads(e.line)["win"]
        for e in _events()
        if e.event_type == "logon_network"
        and "workstationName" not in json.loads(e.line)["win"]["eventdata"]
    )
    message = event["system"]["message"]
    data = event["eventdata"]
    assert "Workstation Name:\t\r\n" in message
    assert f"Source Network Address:\t{data['ipAddress']}\r\n" in message
    assert f"Source Port:\t\t{data['ipPort']}\r\n" in message
    assert f"Process ID:\t\t{data['processId']}\r\n" in message
    assert "Impersonation Level:\t\tImpersonation\r\n" in message


def test_4720_message_resolves_the_parameter_texts_and_the_uac_list():
    message = _first("user_created")["system"]["message"]
    assert "Display Name:\t\t<value not set>\r\n" in message
    assert "Password Last Set:\t<never>\r\n" in message
    uac = "User Account Control:\t\r\n\t\tAccount Disabled\r\n\t\t'Password Not Required'"
    assert uac in message
    assert "Logon Hours:\t\tAll\r\n" in message
    assert "%%" not in message


def test_every_event_type_gets_a_message_and_the_stored_templates_cover_the_profile():
    seen = set()
    for event in _events():
        system = json.loads(event.line)["win"]["system"]
        assert system["message"].startswith('"') and system["message"].endswith('"')
        assert "\n" not in system["message"].replace("\r\n", "")
        seen.add(system["eventID"])
    assert seen == {"4624", "4625", "4648", "4672", "4720"}
    stored = json.loads(wec.MESSAGES_FILE.read_text("utf-8"))
    messages = stored["Microsoft-Windows-Security-Auditing"]["messages"]
    assert set(messages) == {"4624", "4625", "4648", "4672", "4720"}
    assert set(messages["4624"]) >= {"1"}


# --- the extract tool --------------------------------------------------------------------------


def _tool():
    spec = importlib.util.spec_from_file_location(
        "extract_messages", ROOT / "tools" / "extract_messages.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


WEVTUTIL = """name: Prov
parameterFileName: %SystemRoot%\\system32\\msobjs.dll
events:
  event:
    value: 7
    version: 0
    keywords: 0x8000000000000000
    message: First line.

Subject:
\tAccount Name:\t\t%1
  event:
    value: 7
    version: 1
    message: Second %1
  event:
    value: 8
    version: 0
    message: Other
"""


def test_extract_tool_parses_multi_line_templates_by_event_and_version():
    found, parameter_file = _tool().parse_events(WEVTUTIL)
    assert parameter_file == "%SystemRoot%\\system32\\msobjs.dll"
    assert found[(7, 0)] == "First line.\n\nSubject:\n\tAccount Name:\t\t%1"
    assert found[(7, 1)] == "Second %1" and found[(8, 0)] == "Other"


def test_extract_tool_finds_parameter_references_in_text_files(tmp_path):
    (tmp_path / "a.yaml").write_text("x: '%%2313'\ny: \"%%1793 %%1793\"\n", encoding="utf-8")
    (tmp_path / "b.txt").write_text("%%5", encoding="utf-8")
    assert _tool().used_parameters([tmp_path]) == {2313, 1793}


# --- reference samples and shape check ---------------------------------------------------------


def test_own_reference_samples_are_one_wazuh_line_per_event():
    text = SAMPLES.read_text("utf-8")
    assert "\r" not in text.replace("\\r", "") and text.endswith("\n")
    events = _sample_events()
    ids = [e["system"]["eventID"] for e in events]
    assert set(ids) == {"4624", "4625", "4648", "4672", "4720"} and ids.count("4624") == 3
    for win in events:
        assert list(win["system"]) == SYSTEM_KEYS
        assert all(k[0].islower() for k in win["eventdata"])
        assert win["system"]["message"].startswith('"') and "%" not in win["system"]["message"]
    blob = text.lower()
    assert "examplecorp" in blob
    assert not re.search(r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+", blob)


def test_shape_check_passes_against_the_own_reference_samples(synthlog_home):
    result = check_shape(_profile(), str(FILE), ROOT / "samples", representation=REP)
    assert result.passed and not result.issues and not result.warnings
    assert result.representation == REP
    assert [(u.lines, u.selected, u.unparsed) for u in result.samples] == [(8, 8, 0)]


def test_wazuh_shape_check_reports_a_renamed_item_and_a_missing_one(synthlog_home):
    profile = _profile()
    profile.fields = [
        f.model_copy(update={"name": "e4625.Reason"}) if f.name == "e4625.FailureReason" else f
        for f in profile.fields
        if f.name != "e4624.LogonGuid"
    ]
    profile.event_types = [
        e.model_copy(update={"include": ["System.*", e.include[1]]}) for e in profile.event_types
    ]
    with pytest.raises(ValidationFailed) as exc:
        check_shape(profile, str(FILE), ROOT / "samples", representation=REP)
    issues = {(i["kind"], i["key"]) for i in exc.value.data["issues"]}
    assert ("missing_key", "4624:win.eventdata.logonGuid") in issues
    assert ("unknown_key", "4625:win.eventdata.reason") in issues


# --- Wazuh adapter -----------------------------------------------------------------------------

URL = "https://wazuh.test:55000"
USER, PASSWORD = "svc-synthlog-1a2b", "pw-distinct-9f8e7d"


# Rule definitions as GET /rules returns them (shape only; IDs and conditions as on Wazuh 4.9).
DEFINITIONS = {
    "60000": {
        "level": 0,
        "description": "Windows base",
        "details": {
            "decoded_as": "windows_eventchannel",
            "win.system.providerName": {"pattern": r"\.+"},
        },
    },
    "60001": {
        "level": 0,
        "description": "Windows Security channel",
        "details": {"if_sid": "60000", "win.system.channel": {"pattern": "^Security$"}},
    },
    "60103": {
        "level": 0,
        "description": "Windows audit success",
        "details": {
            "if_sid": "60001",
            "win.system.severityValue": {"pattern": "^AUDIT_SUCCESS$|^success$"},
        },
    },
    "60104": {
        "level": 0,
        "description": "Windows audit failure",
        "details": {
            "if_sid": "60001",
            "win.system.severityValue": {"pattern": "^AUDIT_FAILURE$|^failure$"},
        },
    },
    "60105": {
        "level": 5,
        "description": "Windows logon failure",
        "details": {"if_sid": "60104", "win.system.eventID": {"pattern": "^529$|^4625$"}},
    },
    "60106": {
        "level": 3,
        "description": "Windows Logon Success",
        "details": {
            "if_sid": "60103",
            "win.system.eventID": {"pattern": "^528$|^540$|^4624$|^4769$"},
        },
    },
    "60122": {
        "level": 5,
        "description": "Logon Failure - Unknown user or bad password",
        "details": {"if_sid": "60105", "win.system.eventID": {"pattern": "^529$|^4625$"}},
    },
    "67028": {
        "level": 3,
        "description": "Special privileges assigned to new logon",
        "details": {
            "if_sid": "60103",
            "win.system.eventID": {"pattern": "^4672$"},
            "win.eventdata.subjectUserSid": {"pattern": "^S-1-5-18$", "negate": "yes"},
        },
    },
    "60109": {
        "level": 8,
        "description": "User account enabled or created",
        "details": {
            "if_sid": "60103",
            "win.system.eventID": {"pattern": "^624$|^626$|^4720$|^4722$"},
        },
    },
}


class FakeLogtest:
    """Decodes every event as plain json (as Wazuh /logtest does) and serves GET /rules."""

    def __init__(self, definitions: dict[str, dict], decoder: str = "json") -> None:
        self.definitions, self.decoder = definitions, decoder
        self.sent: list[tuple[str, str, str]] = []
        self.rule_queries: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/security/user/authenticate":
            want = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
            ok = request.headers.get("authorization") == f"Basic {want}"
            return httpx.Response(200 if ok else 401, json={"data": {"token": "t"}, "error": 0})
        if path == "/":
            return httpx.Response(200, json={"data": {"api_version": "4.9.0"}, "error": 0})
        if request.method == "PUT" and path == "/logtest":
            body = json.loads(request.content)
            self.sent.append((body["event"], body["log_format"], body["location"]))
            output = {"decoder": {"name": self.decoder}, "data": json.loads(body["event"])}
            return httpx.Response(200, json={"error": 0, "data": {"token": "s", "output": output}})
        if request.method == "GET" and path == "/rules":
            ids = request.url.params["rule_ids"].split(",")
            self.rule_queries.append(request.url.params["rule_ids"])
            items = [dict(id=int(i), **self.definitions[i]) for i in ids if i in self.definitions]
            if not items:
                return httpx.Response(
                    200, json={"error": 1, "message": "No rule was returned", "data": {}}
                )
            return httpx.Response(200, json={"error": 0, "data": {"affected_items": items}})
        return httpx.Response(200, json={"error": 0, "data": {}})


@pytest.fixture
def api(monkeypatch, synthlog_home):
    fake = FakeLogtest(copy.deepcopy(DEFINITIONS))
    monkeypatch.setattr(wazuh, "TRANSPORT", httpx.MockTransport(fake))
    monkeypatch.setenv("WAZUH_API_USER", USER)
    monkeypatch.setenv("WAZUH_API_PASSWORD", PASSWORD)
    return fake


def _validate(*args: str):
    return runner.invoke(app, ["profile", "validate", str(FILE), "--wazuh", URL, "--json", *args])


def test_wazuh_check_decodes_lines_and_checks_rules_against_their_definitions(api):
    result = _validate()
    assert result.exit_code == 0, result.stdout + result.stderr
    data = json.loads(result.stdout)["data"]
    assert data["representation"] == REP
    wz = data["wazuh"]
    assert wz["passed"] and wz["decoders"] == ["json"] and wz["rules_check"] == "definition"
    assert (wz["samples_sent"], wz["samples_ok"]) == (8, 8)
    assert (wz["rendered_sent"], wz["rendered_ok"]) == (20, 20)
    assert all(event.startswith('{"win":{"system":') for event, _, _ in api.sent)
    checks = {c["key"]: (c["rule_id"], c["ok"]) for c in wz["rule_checks"]}
    assert checks == {
        "4624": ("60106", True),
        "4625": ("60122", True),
        "4672": ("67028", True),
        "4720": ("60109", True),
    }
    assert api.rule_queries == [
        "60106,60109,60122,67028",  # the expected rules
        "60103,60105",  # their if_sid parents, one batch
        "60001,60104",
        "60000",
    ]
    chains = {c["key"]: c["chain"] for c in wz["rule_checks"]}
    assert chains["4624"] == ["60103", "60001", "60000"]
    assert chains["4625"] == ["60105", "60104", "60001", "60000"]
    assert "60000 decoded_as" in wz["rule_checks"][0]["unchecked"]


def test_text_output_lists_the_rule_definition_checks(api):
    result = runner.invoke(app, ["profile", "validate", str(FILE), "--wazuh", URL])
    assert result.exit_code == 0, result.stdout + result.stderr
    assert "not fired by /logtest" in result.stdout
    assert "4672 -> 67028 level 3: ok" in result.stdout
    assert "4624 -> 60106 level 3: ok (Windows Logon Success) via 60103 < 60001 < 60000" in (
        result.stdout
    )
    assert "not checked: 60000 decoded_as" in result.stdout


def test_rule_missing_on_the_manager_fails(api):
    del api.definitions["60109"]
    result = _validate()
    assert result.exit_code == 1
    wz = json.loads(result.stdout)["data"]["wazuh"]
    bad = [c for c in wz["rule_checks"] if not c["ok"]]
    assert [(c["key"], c["problem"]) for c in bad] == [("4720", "rule not found on the manager")]


def test_rule_whose_event_id_condition_does_not_fit_fails(api):
    api.definitions["60122"]["details"]["win.system.eventID"] = {"pattern": "^529$"}
    result = _validate()
    assert result.exit_code == 1
    wz = json.loads(result.stdout)["data"]["wazuh"]
    bad = next(c for c in wz["rule_checks"] if not c["ok"])
    assert bad["key"] == "4625" and "win.system.eventID '4625' fails condition" in bad["problem"]


def test_negated_condition_that_matches_fails(api):
    api.definitions["67028"]["details"]["win.eventdata.subjectUserSid"] = {
        "pattern": "^S-1-5-21",
        "negate": "yes",
    }
    result = _validate()
    assert result.exit_code == 1
    wz = json.loads(result.stdout)["data"]["wazuh"]
    bad = next(c for c in wz["rule_checks"] if not c["ok"])
    assert bad["key"] == "4672" and "matches negated condition" in bad["problem"]


def test_required_field_not_decoded_fails_the_line(api, monkeypatch):
    real = api.__call__

    def drop_channel(request):
        response = real(request)
        if request.method == "PUT":
            body = response.json()
            body["data"]["output"]["data"]["win"]["system"].pop("channel")
            return httpx.Response(200, json=body)
        return response

    monkeypatch.setattr(wazuh, "TRANSPORT", httpx.MockTransport(drop_channel))
    result = _validate()
    assert result.exit_code == 1
    assert "not decoded: win.system.channel" in result.stdout


def test_wazuh_check_fails_when_the_decoder_is_not_json(api):
    api.decoder = "windows_other"
    result = _validate()
    assert result.exit_code == 1
    assert "expected decoder json" in result.stdout


def _rule_problems(api, key):
    result = _validate()
    wz = json.loads(result.stdout)["data"]["wazuh"]
    return result, {c["key"]: c for c in wz["rule_checks"]}[key]


def test_ancestor_field_that_fails_names_the_ancestor_and_the_field(api, monkeypatch):
    # a Security event with Level 4: Wazuh would call it INFORMATION and rule 60103 would not fire
    real = api.__call__

    def informational(request):
        response = real(request)
        if request.method == "PUT":
            body = response.json()
            body["data"]["output"]["data"]["win"]["system"]["severityValue"] = "INFORMATION"
            return httpx.Response(200, json=body)
        return response

    monkeypatch.setattr(wazuh, "TRANSPORT", httpx.MockTransport(informational))
    result, check = _rule_problems(api, "4624")
    assert result.exit_code == 1 and not check["ok"] and check["chain"] == []
    assert check["problem"] == (
        "60103: win.system.severityValue 'INFORMATION' !~ ^AUDIT_SUCCESS$|^success$"
    )
    shown = runner.invoke(app, ["profile", "validate", str(FILE), "--wazuh", URL])
    text = shown.stdout + shown.stderr
    assert (
        "4624 -> 60106 level 3: FAIL (Windows Logon Success); 60103: win.system.severityValue "
        "'INFORMATION' !~ ^AUDIT_SUCCESS$|^success$"
    ) in text


def test_missing_parent_rule_fails_the_rule(api):
    del api.definitions["60001"]
    result, check = _rule_problems(api, "4720")
    assert result.exit_code == 1 and not check["ok"]
    assert check["problem"].startswith("60001: parent rule (if_sid of 60103) not found")


def test_if_sid_cycle_is_stopped(api):
    api.definitions["60000"]["details"]["if_sid"] = "60103"
    result, check = _rule_problems(api, "4720")
    assert result.exit_code == 1 and not check["ok"]
    assert "if_sid cycle (60109 < 60103 < 60001 < 60000 < 60103)" in check["problem"]


def test_any_one_of_several_if_sid_parents_is_enough(api):
    api.definitions["60109"]["details"]["if_sid"] = "60104, 60103"  # failure parent fails
    result, check = _rule_problems(api, "4720")
    assert result.exit_code == 0 and check["ok"]
    assert check["chain"] == ["60103", "60001", "60000"]
    api.definitions["60109"]["details"]["if_sid"] = "60104,60105"
    result, check = _rule_problems(api, "4720")
    assert result.exit_code == 1
    assert "60104: win.system.severityValue 'AUDIT_SUCCESS' !~" in check["problem"]
    assert "60105: win.system.eventID '4720' !~ ^529$|^4625$" in check["problem"]


def test_decoded_as_and_other_non_field_conditions_are_not_checked_and_are_listed(api):
    api.definitions["60000"]["details"]["decoded_as"] = "something_else"
    api.definitions["60001"]["details"]["if_group"] = "x"
    result, check = _rule_problems(api, "4720")
    assert result.exit_code == 0 and check["ok"]
    assert check["unchecked"] == ["60001 if_group", "60000 decoded_as"]


def test_sysmon_like_chain_with_a_base_rule_passes(api):
    from synthlog.models.validation import WazuhResult
    from synthlog.services.validate import _check_definitions, _Sent
    from synthlog.validate.targets.wazuh import LogtestResult

    api.definitions.update(
        {
            "61600": {
                "level": 0,
                "details": {
                    "if_sid": "60000",
                    "win.system.channel": {"pattern": "^Microsoft-Windows-Sysmon/Operational$"},
                },
            },
            "61603": {
                "level": 3,
                "description": "Sysmon - Event 1",
                "details": {"if_sid": "61600", "win.system.eventID": {"pattern": "^1$"}},
            },
        }
    )
    data = {
        "win": {
            "system": {
                "providerName": "Microsoft-Windows-Sysmon",
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "eventID": "1",
            }
        }
    }
    sent = [_Sent("process_create", "1", LogtestResult(decoder="json", data=data))]
    client = wazuh.WazuhClient(URL, USER, PASSWORD)
    result = WazuhResult(url=URL)
    _check_definitions(client, {"1": "61603"}, sent, result)
    check = result.rule_checks[0]
    assert check.ok and check.chain == ["61600", "60000"]


def test_os_regex_translation():
    from synthlog.services.validate import _os_regex

    assert _os_regex(r"^4624$|^4769$").search("4624")
    assert not _os_regex(r"^4624$").search("14624")
    assert _os_regex(r"\.+").search("anything")
    assert _os_regex(r"^S-1-5-18$").search("S-1-5-18")
    assert _os_regex(r"\d+\s\w+").search("12 ab")
    assert not _os_regex(r"a.b").search("axb")  # a plain dot is literal in OS_Regex


def test_event_type_rule_overrides_the_event_id_rule():
    from synthlog.services.validate import _rule_for

    rules = {"4625": "60122", "logon_failed_bad_password": "60999"}
    assert _rule_for(rules, "logon_failed_bad_password", "4625") == "60999"
    assert _rule_for(rules, "logon_failed_unknown_user", "4625") == "60122"
    assert _rule_for(rules, "special_privileges", "4672") is None
    assert _rule_for({}, "x", "1") is None
