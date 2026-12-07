"""Shape check and scaffold for xml bodies: Winlogbeat documents with and without event.original.

The documents are written here (EXAMPLECORP names), shaped like the Winlogbeat test files.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from synthlog.errors import InputError, ValidationFailed
from synthlog.profiles import loader
from synthlog.profiles.scaffold import SampleText, build_draft
from synthlog.profiles.schema import Profile, check_references
from synthlog.validate.parsers.winlogbeat import (
    WinlogbeatError,
    event_of,
    looks_like_document,
    parse_document,
)
from synthlog.validate.shape import check_shape

PATH = "packages/windows/data_stream/forwarded/_dev/test/pipeline/test-security.json"
REF = f"elastic-integrations@7500e656:{PATH}"
PID = "acme.win.security"

LOGON = {  # 4624: names and values of a network logon
    "SubjectUserSid": "S-1-0-0",
    "SubjectUserName": "-",
    "TargetUserName": "finance.user01",
    "LogonType": "3",
    "LogonId": "0x3e7",
    "IpAddress": "10.20.31.45",
}
CREATED = {"TargetUserName": "svc_backup2", "SubjectUserName": "it.admin", "Uac": "0x15"}


def xml_original(event_id: int, data: dict[str, str]) -> str:
    items = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-A5BA-"
        f"3E3B0328C30D}}'/><EventID>{event_id}</EventID><Version>0</Version><Level>4</Level>"
        "<Task>12544</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords>"
        "<TimeCreated SystemTime='2026-11-30T03:10:05.0000000Z'/>"
        "<EventRecordID>48211</EventRecordID><Correlation/>"
        "<Execution ProcessID='712' ThreadID='1840'/><Channel>Security</Channel>"
        "<Computer>FIN-LT-0231.corp.example.com</Computer><Security/></System>"
        f"<EventData>{items}</EventData></Event>"
    )


def winlog_event(event_id: int, data: dict[str, str], original: bool, **winlog: Any) -> dict:
    event: dict[str, Any] = {"@timestamp": "2026-11-30T03:10:05.000Z", "event": {"code": event_id}}
    if original:
        event["event"]["original"] = xml_original(event_id, data)
    event["winlog"] = {
        "channel": "Security",
        "computer_name": "FIN-LT-0231.corp.example.com",
        "event_id": str(event_id),
        "level": "information",
        "opcode": "Info",
        "process": {"pid": 712, "thread": {"id": 1840}},
        "provider_name": "Microsoft-Windows-Security-Auditing",
        "provider_guid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
        "record_id": 48211,
        "time_created": "2026-11-30T03:10:05.000Z",
        "version": 0,
        "keywords": ["Audit Success"],
        "event_data": dict(reversed(list(data.items()))),  # Winlogbeat does not keep the order
        **winlog,
    }
    return event


def document(*events: dict) -> str:
    return json.dumps({"events": list(events)}, indent=4)


def profile_data() -> dict:
    system = [
        {"name": "System.Provider.Name", "const": "Microsoft-Windows-Security-Auditing"},
        {"name": "System.Provider.Guid", "const": "{54849625-5478-4994-A5BA-3E3B0328C30D}"},
        {"name": "System.EventID", "type": "int", "const": 4624},
        {"name": "System.Version", "type": "int", "const": 0},
        {"name": "System.Level", "type": "int", "const": 4},
        {"name": "System.Task", "type": "int", "const": 12544},
        {"name": "System.Opcode", "type": "int", "const": 0},
        {"name": "System.Keywords", "const": "0x8020000000000000"},
        {
            "name": "System.TimeCreated.SystemTime",
            "gen": "time.utc",
            "fmt": "%Y-%m-%dT%H:%M:%S.%f0Z",
        },
        {"name": "System.EventRecordID", "type": "int", "gen": "counter", "args": {"start": 1}},
        {"name": "System.Execution.ProcessID", "type": "int", "from": "host.lsass_pid"},
        {"name": "System.Execution.ThreadID", "type": "int", "gen": "int"},
        {"name": "System.Channel", "const": "Security"},
        {"name": "System.Computer", "from": "host.fqdn"},
    ]
    logon = [
        {"name": "e4624.SubjectUserSid", "const": "S-1-0-0"},
        {"name": "e4624.SubjectUserName", "const": "-"},
        {"name": "e4624.TargetUserName", "from": "user.account"},
        {"name": "e4624.LogonType", "type": "int", "const": 3},
        {"name": "e4624.LogonId", "gen": "hex", "args": {"prefix": "0x", "pad": False}},
        {"name": "e4624.IpAddress", "type": "ip", "from": "activity.dst.ip"},
    ]
    created = [
        {"name": "e4720.TargetUserName", "const": "svc_backup2"},
        {"name": "e4720.SubjectUserName", "from": "user.admin_account"},
        {"name": "e4720.Uac", "const": "0x15"},
    ]
    return {
        "id": PID,
        "vendor": "Acme",
        "product": "Win",
        "log_type": "security",
        "provenance": {"samples": [REF]},
        "format": {"envelope": {"type": "none"}, "body": {"type": "xml"}},
        "fields": [*system, *logon, *created],
        "event_types": [
            {"name": "logon", "weight": 3, "include": ["System.*", "e4624.*"]},
            {
                "name": "created",
                "include": ["System.*", "e4720.*"],
                "set": {"System.EventID": 4720, "System.Task": 13824},
            },
        ],
    }


def setup(tmp_path, synthlog_home, *, events=None, edit=None) -> tuple[Path, Path]:
    samples = tmp_path / "samples"
    sample_file = samples / "elastic-integrations" / "7500e656aaaaaaaa" / PATH
    sample_file.parent.mkdir(parents=True)
    sample_file.write_text(
        document(
            *(
                events
                or [
                    winlog_event(4624, LOGON, False),
                    winlog_event(4720, CREATED, True),
                ]
            )
        ),
        encoding="utf-8",
    )
    data = profile_data()
    if edit:
        edit(data)
    lib = tmp_path / "lib"
    target = lib / "acme" / "win" / "security.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(
        f"library: {lib.as_posix()}\nsamples: {samples.as_posix()}\n", encoding="utf-8"
    )
    return target, samples


def check(tmp_path, synthlog_home, **kwargs):
    target, samples = setup(tmp_path, synthlog_home, **kwargs)
    return check_shape(loader.load_file(target), str(target), samples)


def failure(tmp_path, synthlog_home, **kwargs) -> dict[tuple[str, str], dict]:
    with pytest.raises(ValidationFailed) as exc:
        check(tmp_path, synthlog_home, **kwargs)
    return {(i["kind"], i["key"]): i for i in exc.value.data["issues"]}


# --- Winlogbeat documents ----------------------------------------------------------------------


def test_document_is_recognised_and_events_are_read():
    text = document(winlog_event(4624, LOGON, False), winlog_event(4720, CREATED, True))
    assert looks_like_document(text)
    assert not looks_like_document('{"a": 1}') and not looks_like_document("plain line")
    first, second = parse_document(text)
    assert not first.ordered and second.ordered  # only the XML has the real order
    assert second.raw.startswith("<Event ")


def test_original_gives_the_exact_system_section_and_item_order():
    event = event_of(winlog_event(4720, CREATED, True))
    keys = [p.key for p in event.pairs if p.key.startswith("EventData.")]
    assert keys == ["EventData.TargetUserName", "EventData.SubjectUserName", "EventData.Uac"]
    assert dict((p.key, p.value) for p in event.pairs)["System.Task"] == "12544"


def test_without_original_the_system_section_is_rebuilt_from_winlog():
    event = event_of(winlog_event(4624, LOGON, False, keywords=["Audit Failure"]))
    pairs = {p.key: p.value for p in event.pairs}
    assert pairs["System.EventID"] == "4624" and pairs["System.Version"] == "0"
    assert pairs["System.Level"] == "4" and pairs["System.Opcode"] == "0"
    assert pairs["System.Keywords"] == "0x8010000000000000"
    assert pairs["System.Task"] == "0"  # Winlogbeat has no numeric task: a neutral int
    assert pairs["System.Execution.ProcessID"] == "712"
    assert pairs["System.Execution.ThreadID"] == "1840"
    assert pairs["System.EventRecordID"] == "48211"
    assert pairs["System.Computer"] == "FIN-LT-0231.corp.example.com"
    assert pairs["System.Correlation"] == "" and pairs["System.Security"] == ""
    assert [p.key for p in event.pairs][:3] == [
        "System.Provider.Name",
        "System.Provider.Guid",
        "System.EventID",
    ]
    assert {p.key for p in event.pairs if p.key.startswith("EventData.")} == {
        f"EventData.{k}" for k in LOGON
    }


def test_events_that_are_not_windows_events_are_errors_not_crashes():
    assert isinstance(parse_document(document({"a": 1}))[0], WinlogbeatError)
    bad_xml = winlog_event(4624, LOGON, False)
    bad_xml["event"]["original"] = "<Event><System></Event>"
    with pytest.raises(WinlogbeatError, match="not valid XML"):
        event_of(bad_xml)


# --- shape check -------------------------------------------------------------------------------


def test_matching_profile_passes_against_xml_and_winlogbeat_only_samples(tmp_path, synthlog_home):
    result = check(tmp_path, synthlog_home)
    assert result.passed and not result.issues
    assert [(u.lines, u.selected) for u in result.samples] == [(2, 2)]


def test_an_event_id_without_a_sample_is_reported(tmp_path, synthlog_home):
    def other(data):
        data["event_types"][1]["set"]["System.EventID"] = 4999

    issues = failure(tmp_path, synthlog_home, edit=other)
    assert ("event_id", "4999") in issues
    assert (
        "samples have 4624 (1 event(s)), 4720 (1 event(s))"
        in issues[("event_id", "4999")]["message"]
    )


def test_a_data_item_the_sample_does_not_have_is_unknown_for_that_event_id(tmp_path, synthlog_home):
    def extra(data):
        data["fields"].append({"name": "e4624.Surprise", "const": "x"})
        data["event_types"][0]["include"] = ["System.*", "e4624.*"]

    issues = failure(tmp_path, synthlog_home, edit=extra)
    assert ("unknown_key", "4624:EventData.Surprise") in issues


def test_a_missing_data_item_is_reported(tmp_path, synthlog_home):
    def drop(data):
        data["fields"] = [f for f in data["fields"] if f["name"] != "e4624.LogonId"]

    issues = failure(tmp_path, synthlog_home, edit=drop)
    assert ("missing_key", "4624:EventData.LogonId") in issues


def test_an_optional_item_may_be_absent(tmp_path, synthlog_home):
    def optional(data):
        for f in data["fields"]:
            if f["name"] == "e4624.LogonId":
                f.update(optional=True, omit_prob=1.0)

    assert check(tmp_path, synthlog_home, edit=optional).passed


def test_item_order_is_checked_against_the_xml_original(tmp_path, synthlog_home):
    def swap(data):
        names = [f["name"] for f in data["fields"]]
        i, j = names.index("e4720.TargetUserName"), names.index("e4720.SubjectUserName")
        data["fields"][i], data["fields"][j] = data["fields"][j], data["fields"][i]

    issues = failure(tmp_path, synthlog_home, edit=swap)
    assert ("order", "4720:EventData.TargetUserName,EventData.SubjectUserName") in issues


def test_item_order_is_not_checked_when_the_sample_has_none(tmp_path, synthlog_home):
    def swap(data):
        names = [f["name"] for f in data["fields"]]
        i, j = names.index("e4624.SubjectUserSid"), names.index("e4624.IpAddress")
        data["fields"][i], data["fields"][j] = data["fields"][j], data["fields"][i]

    assert check(tmp_path, synthlog_home, edit=swap).passed  # 4624 sample has no original


def test_value_shapes_are_compared(tmp_path, synthlog_home):
    def text(data):
        for f in data["fields"]:
            if f["name"] == "e4624.LogonType":
                f.update(const="three")  # an int in the sample

    issues = failure(tmp_path, synthlog_home, edit=text)
    assert ("value_shape", "4624:EventData.LogonType") in issues


def test_ipv6_and_ipv4_addresses_are_the_same_shape(tmp_path, synthlog_home):
    def v6(data):
        for f in data["fields"]:
            if f["name"] == "e4624.IpAddress":
                f.pop("from")
                f.update(const="::1")

    assert check(tmp_path, synthlog_home, edit=v6).passed


def test_system_elements_are_compared_too(tmp_path, synthlog_home):
    def drop(data):
        data["fields"] = [f for f in data["fields"] if f["name"] != "System.Opcode"]

    issues = failure(tmp_path, synthlog_home, edit=drop)
    assert ("missing_key", "4720:System.Opcode") in issues
    assert ("missing_key", "4624:System.Opcode") in issues  # also from the rebuilt events


def test_system_time_must_be_utc(tmp_path, synthlog_home):
    def local(data):
        for f in data["fields"]:
            if f["name"] == "System.TimeCreated.SystemTime":
                f.clear()
                f.update(name="System.TimeCreated.SystemTime", const="2026-11-30T03:10:05+07:00")

    issues = failure(tmp_path, synthlog_home, edit=local)
    assert ("timestamp", "System.TimeCreated.SystemTime") in issues


def test_select_filters_events_by_a_pair_key(tmp_path, synthlog_home):
    def only(data):
        data["provenance"]["select"] = {"System.EventID": "4720"}
        data["event_types"] = data["event_types"][1:]

    result = check(tmp_path, synthlog_home, edit=only)
    assert [(u.lines, u.selected) for u in result.samples] == [(2, 1)]


def test_an_event_that_is_not_windows_is_counted_not_fatal(tmp_path, synthlog_home):
    events = [winlog_event(4624, LOGON, False), winlog_event(4720, CREATED, True), {"x": 1}]
    result = check(tmp_path, synthlog_home, events=events)
    assert [(u.lines, u.selected, u.unparsed) for u in result.samples] == [(3, 2, 1)]
    assert "could not be parsed" in result.warnings[0]


def test_a_document_without_matching_events_is_an_error(tmp_path, synthlog_home):
    target, samples = setup(
        tmp_path,
        synthlog_home,
        edit=lambda d: d["provenance"].update(select={"System.EventID": "1"}),
    )
    with pytest.raises(ValidationFailed, match="no sample line matches select"):
        check_shape(loader.load_file(target), str(target), samples)


# --- scaffold ----------------------------------------------------------------------------------


def _draft(*texts: str, **kwargs) -> tuple[str, Profile]:
    draft = build_draft(
        [
            SampleText(ref=f"synthlog:samples/windows/s{i}.json", text=t)
            for i, t in enumerate(texts)
        ],
        PID,
        **kwargs,
    )
    return draft.text, Profile.model_validate(yaml.safe_load(draft.text))


def test_scaffold_makes_one_event_type_per_event_id_with_its_own_group():
    text = document(
        winlog_event(4624, LOGON, False),
        winlog_event(4624, LOGON, False),
        winlog_event(4720, CREATED, True),
    )
    _, profile = _draft(text)
    assert profile.format.body.type == "xml" and profile.status == "draft"
    assert not check_references(profile)
    assert [(e.name, e.weight) for e in profile.event_types] == [
        ("event_4624", 2.0),
        ("event_4720", 1.0),
    ]
    names = [f.name for f in profile.fields]
    assert "System.EventID" in names and "System.Correlation" not in names  # implicit
    assert names.index("e4720.TargetUserName") < names.index("e4720.SubjectUserName")  # XML order
    assert profile.event_types[1].set["System.EventID"].const == 4720
    assert profile.event_types[1].include == ["System.*", "e4720.*"]
    time = next(f for f in profile.fields if f.name == "System.TimeCreated.SystemTime")
    assert time.gen == "time.utc" and time.fmt == "%Y-%m-%dT%H:%M:%S.%f0Z"  # seven digits


def test_scaffold_warns_when_the_item_order_is_not_known():
    draft = build_draft(
        [SampleText("synthlog:samples/windows/a.json", document(winlog_event(4624, LOGON, False)))],
        PID,
    )
    assert any("no event.original" in w for w in draft.warnings)
    quiet = build_draft(
        [
            SampleText(
                "synthlog:samples/windows/a.json", document(winlog_event(4720, CREATED, True))
            )
        ],
        PID,
    )
    assert not quiet.warnings


def test_scaffold_with_one_event_id_uses_plain_names_and_the_default_event_type():
    text, profile = _draft(document(winlog_event(4720, CREATED, True)))
    assert [e.name for e in profile.event_types] == ["default"]
    assert "EventData.TargetUserName" in [f.name for f in profile.fields]
    assert "include" not in text


def test_scaffold_select_and_errors():
    text = document(winlog_event(4624, LOGON, False), winlog_event(4720, CREATED, True))
    _, profile = _draft(text, select={"System.EventID": "4720"})
    assert [e.name for e in profile.event_types] == ["default"]
    with pytest.raises(InputError, match="no sample event matches --select"):
        _draft(text, select={"System.EventID": "1"})


def test_scaffolded_draft_passes_its_own_shape_check(tmp_path, synthlog_home):
    text = document(winlog_event(4624, LOGON, False), winlog_event(4720, CREATED, True))
    draft, _ = _draft(text)
    samples = tmp_path / "samples"
    sample_file = samples / "elastic-integrations" / "7500e656aaaaaaaa" / PATH
    sample_file.parent.mkdir(parents=True)
    sample_file.write_text(text, encoding="utf-8")
    lib = tmp_path / "lib"
    target = lib / "acme" / "win" / "security.yaml"
    target.parent.mkdir(parents=True)
    data = yaml.safe_load(draft)
    data["provenance"]["samples"] = [REF]
    target.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    result = check_shape(loader.load_file(target), str(target), samples)
    assert result.passed
