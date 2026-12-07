"""XML body: formatter, escaping, element order, engine rendering and the parser."""

from __future__ import annotations

import random
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from typing import Any

import pytest

from synthlog.env.lab_default import Device, LabEntities
from synthlog.errors import InputError
from synthlog.profiles.schema import Profile, XmlBody, check_references
from synthlog.render.engine import Engine
from synthlog.render.formats.xml import (
    NAMESPACE,
    SYSTEM,
    XmlItem,
    data_name,
    escape_attr,
    escape_text,
    format_xml,
)
from synthlog.validate.parsers.xml import XmlParseError, pair_key, parse_xml

NS = {"e": NAMESPACE}
WHEN = datetime(2026, 11, 30, 3, 10, 5, 123456, tzinfo=UTC)
DEVICE = Device(id="w-1", hostname="W1", serial="W1", source_ip="192.0.2.5")
HOST = {"name": "FIN-LT-0231", "fqdn": "FIN-LT-0231.corp.example.com", "lsass_pid": 712}
USER = {"account": "finance.user01", "domain": "EXAMPLECORP"}


def system(**changes: Any) -> list[XmlItem]:
    values: dict[str, Any] = {
        "System.Provider.Name": "Microsoft-Windows-Security-Auditing",
        "System.Provider.Guid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
        "System.EventID": 4648,
        "System.Version": 0,
        "System.Level": 4,
        "System.Task": 12544,
        "System.Opcode": 0,
        "System.Keywords": "0x8020000000000000",
        "System.TimeCreated.SystemTime": "2026-11-30T03:10:05.0000000Z",
        "System.EventRecordID": 48211,
        "System.Execution.ProcessID": 712,
        "System.Execution.ThreadID": 1840,
        "System.Channel": "Security",
        "System.Computer": "FIN-LT-0231.corp.example.com",
    }
    values.update(changes)
    return [XmlItem(k, v) for k, v in values.items()]


def fmt(items: list[XmlItem], **body: Any) -> str:
    return format_xml(XmlBody(type="xml", **body), items)


# --- formatter ---------------------------------------------------------------------------------


def test_event_has_the_windows_layout_and_single_quotes():
    text = fmt([*system(), XmlItem("e4648.SubjectUserName", "finance.user01")])
    assert text == (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='Microsoft-Windows-Security-Auditing' "
        "Guid='{54849625-5478-4994-A5BA-3E3B0328C30D}'/>"
        "<EventID>4648</EventID><Version>0</Version><Level>4</Level><Task>12544</Task>"
        "<Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords>"
        "<TimeCreated SystemTime='2026-11-30T03:10:05.0000000Z'/>"
        "<EventRecordID>48211</EventRecordID><Correlation/>"
        "<Execution ProcessID='712' ThreadID='1840'/><Channel>Security</Channel>"
        "<Computer>FIN-LT-0231.corp.example.com</Computer><Security/></System>"
        "<EventData><Data Name='SubjectUserName'>finance.user01</Data></EventData></Event>"
    )
    assert '"' not in text


def test_system_elements_keep_their_order_whatever_the_field_order():
    shuffled = list(reversed(system()))
    tags = [c.tag.rpartition("}")[2] for c in ET.fromstring(fmt(shuffled))[0]]
    assert tags == list(SYSTEM)  # Provider ... Computer, Security


def test_optional_attributes_fill_correlation_and_security():
    items = [
        *system(),
        XmlItem("System.Correlation.ActivityID", "{11111111-2222-3333-4444-555555555555}"),
        XmlItem("System.Security.UserID", "S-1-5-18"),
    ]
    text = fmt(items)
    assert "<Correlation ActivityID='{11111111-2222-3333-4444-555555555555}'/>" in text
    assert "<Security UserID='S-1-5-18'/>" in text
    assert "<Correlation/>" in fmt(system())


def test_event_without_data_has_no_eventdata_element():
    assert "EventData" not in fmt(system())


def test_a_system_value_of_none_is_left_out():
    text = fmt([*system(), XmlItem("System.Security.UserID", None)])
    assert "<Security/>" in text


def test_attribute_quote_can_be_double():
    text = fmt([*system(), XmlItem("e1.A", "x")], attr_quote='"')
    assert text.startswith('<Event xmlns="http://schemas.microsoft.com/win/2004/08/')
    assert '<Data Name="A">x</Data>' in text and "'" not in text
    root = ET.fromstring(text)
    assert root.find("e:EventData/e:Data", NS).get("Name") == "A"


def test_timestamp_is_written_as_given_with_seven_digits():
    text = fmt(system(**{"System.TimeCreated.SystemTime": "2026-11-30T03:10:05.1234560Z"}))
    stamp = ET.fromstring(text).find("e:System/e:TimeCreated", NS).get("SystemTime")
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z", stamp)


@pytest.mark.parametrize(
    ("raw", "text"),
    [
        ("a & b", "a &amp; b"),
        ("<tag>", "&lt;tag&gt;"),
        ('O\'Brien "x"', 'O\'Brien "x"'),  # quotes are fine in element text
        ("line1\nline2\r\n", "line1&#xA;line2&#xD;&#xA;"),
        ("\x00bad\x0b", "\ufffdbad\ufffd"),  # not allowed in XML 1.0
        ("caf\u00e9 \u65e5\u672c", "caf\u00e9 \u65e5\u672c"),
        ("&amp;", "&amp;amp;"),  # never re-escaped or left alone
    ],
)
def test_text_escaping(raw, text):
    assert escape_text(raw) == text


def test_attribute_escaping_covers_its_quote_and_white_space():
    assert escape_attr('it\'s "x" & <y>') == 'it&apos;s "x" &amp; &lt;y&gt;'
    assert escape_attr('it\'s "x"', '"') == "it's &quot;x&quot;"
    assert escape_attr("a\tb\nc") == "a&#x9;b&#xA;c"


def test_special_characters_round_trip_through_a_parser():
    nasty = {
        "Name": "R&D <test> 'quoted' \"double\"",
        "Path": "C:\\Users\\a&b\\x'y.txt",
        "Multi": "SeBackupPrivilege\n\t\t\tSeDebugPrivilege",
        "Unicode": "caf\u00e9 \u65e5\u672c",
    }
    items = [*system(), *(XmlItem(f"e4648.{k}", v) for k, v in nasty.items())]
    text = fmt(items)
    assert "\n" not in text  # one line
    root = ET.fromstring(text)  # well-formed
    found = {d.get("Name"): d.text for d in root.findall("e:EventData/e:Data", NS)}
    assert found == nasty
    assert "<Data Name='Name'>R&amp;D &lt;test&gt; 'quoted' \"double\"</Data>" in text
    assert [(p.key, p.value) for p in parse_xml(text) if p.key.startswith("EventData.")] == [
        (f"EventData.{k}", v) for k, v in nasty.items()
    ]


def test_hostile_values_cannot_break_out_of_the_markup():
    evil = "</Data></EventData><System/><Data Name='x'>"
    text = fmt([*system(), XmlItem("e1.A", evil)])
    root = ET.fromstring(text)
    assert [c.tag.rpartition("}")[2] for c in root] == ["System", "EventData"]
    assert root.find("e:EventData/e:Data", NS).text == evil


def test_empty_data_is_self_closing_or_a_pair():
    items = [*system(), XmlItem("e1.A", ""), XmlItem("e1.B", None), XmlItem("e1.C", "-")]
    assert "<Data Name='A'/><Data Name='B'/><Data Name='C'>-</Data>" in fmt(items)
    assert "<Data Name='A'></Data><Data Name='B'></Data>" in fmt(items, empty="pair")


def test_data_name_is_the_part_after_the_group():
    assert data_name("e4624.LogonType") == "LogonType"
    assert data_name("EventData.IpAddress") == "IpAddress"
    assert data_name("Plain") == "Plain"
    assert pair_key("e4624.LogonType") == "EventData.LogonType"
    assert pair_key("System.EventID") == "System.EventID"


def test_numbers_and_bools_are_written_as_text():
    text = fmt([*system(), XmlItem("e1.A", 0), XmlItem("e1.B", True), XmlItem("e1.C", 1.5)])
    assert "<Data Name='A'>0</Data><Data Name='B'>true</Data><Data Name='C'>1.5</Data>" in text


@pytest.mark.parametrize(
    ("items", "message"),
    [
        ([XmlItem("System.Nope", "x")], "not a System element"),
        ([XmlItem("System.EventID.Foo", "x")], "holds text"),
        ([XmlItem("System.Provider.Foo", "x")], "takes the attributes"),
        (
            [i for i in system() if i.name != "System.Computer"],
            "needs a value for System.Computer",
        ),
    ],
)
def test_bad_system_fields_are_input_errors(items, message):
    with pytest.raises(InputError, match=message):
        fmt(items)


# --- parser ------------------------------------------------------------------------------------


def test_parse_gives_system_and_eventdata_pairs_in_document_order():
    text = fmt([*system(), XmlItem("e1.A", "x"), XmlItem("e1.B", "")])
    pairs = [(p.key, p.value) for p in parse_xml(text)]
    assert pairs[:4] == [
        ("System.Provider.Name", "Microsoft-Windows-Security-Auditing"),
        ("System.Provider.Guid", "{54849625-5478-4994-A5BA-3E3B0328C30D}"),
        ("System.EventID", "4648"),
        ("System.Version", "0"),
    ]
    assert ("System.Correlation", "") in pairs and ("System.Security", "") in pairs
    assert pairs[-2:] == [("EventData.A", "x"), ("EventData.B", "")]


@pytest.mark.parametrize(
    "text",
    ["<Event><System></Event>", "not xml", "<Other/>", "<Event><Weird/></Event>", ""],
)
def test_malformed_or_foreign_xml_is_a_parse_error(text):
    with pytest.raises(XmlParseError):
        parse_xml(text)


def test_parser_reads_the_bundled_original_style():
    original = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='P' Guid='{G}'/><EventID>4672</EventID><Correlation/>"
        "<Execution ProcessID='1' ThreadID='2'/><Security/></System>"
        "<EventData><Data Name='A'>x</Data><Data Name='B'/></EventData></Event>"
    )
    keys = [p.key for p in parse_xml(original)]
    assert keys == [
        "System.Provider.Name",
        "System.Provider.Guid",
        "System.EventID",
        "System.Correlation",
        "System.Execution.ProcessID",
        "System.Execution.ThreadID",
        "System.Security",
        "EventData.A",
        "EventData.B",
    ]


# --- engine ------------------------------------------------------------------------------------


def make_profile(fields: list[dict], **overrides: Any) -> Profile:
    base = [
        {"name": "System.Provider.Name", "const": "Microsoft-Windows-Security-Auditing"},
        {"name": "System.EventID", "type": "int", "const": 4624},
        {
            "name": "System.TimeCreated.SystemTime",
            "gen": "time.utc",
            "fmt": "%Y-%m-%dT%H:%M:%S.%f0Z",
        },
        {"name": "System.Channel", "const": "Security"},
        {"name": "System.Computer", "from": "host.fqdn"},
    ]
    data: dict[str, Any] = {
        "id": "acme.win.security",
        "vendor": "Acme",
        "product": "Win",
        "log_type": "security",
        "provenance": {"samples": ["synthlog:samples/x.json"]},
        "format": {"envelope": {"type": "none"}, "body": {"type": "xml"}},
        "fields": [*base, *fields],
    }
    data.update(overrides)
    return Profile.model_validate(data)


def render(profile: Profile, seed: int = 1) -> str:
    return Engine(profile, random.Random(seed)).render(DEVICE, {}, WHEN, host=HOST, user=USER).line


def test_engine_renders_fields_from_the_context_with_a_seven_digit_time():
    profile = make_profile(
        [
            {"name": "e4624.TargetUserName", "from": "user.account"},
            {"name": "e4624.LogonId", "gen": "hex", "args": {"length": 5, "prefix": "0x"}},
        ]
    )
    assert not check_references(profile)
    root = ET.fromstring(render(profile))
    assert (
        root.find("e:System/e:TimeCreated", NS).get("SystemTime") == "2026-11-30T03:10:05.1234560Z"
    )
    assert root.find("e:System/e:Computer", NS).text == "FIN-LT-0231.corp.example.com"
    data = {d.get("Name"): d.text for d in root.findall("e:EventData/e:Data", NS)}
    assert data["TargetUserName"] == "finance.user01"
    assert re.fullmatch(r"0x[0-9a-f]{5}", data["LogonId"])


def test_hex_without_padding_has_no_leading_zeros():
    profile = make_profile(
        [{"name": "e1.P", "gen": "hex", "args": {"length": 4, "prefix": "0x", "pad": False}}]
    )
    for seed in range(40):
        value = re.search(r"Name='P'>([^<]*)<", render(profile, seed))[1]
        assert re.fullmatch(r"0x(0|[1-9a-f][0-9a-f]{0,3})", value)


def test_optional_data_item_can_be_left_out():
    profile = make_profile(
        [
            {"name": "e1.A", "const": "x"},
            {"name": "e1.W", "const": "", "optional": True, "omit_empty": True},
        ]
    )
    text = render(profile)
    assert "Name='A'" in text and "Name='W'" not in text


def test_event_types_pick_a_field_group_and_override_values():
    profile = make_profile(
        [
            {"name": "e1.A", "const": "one"},
            {"name": "e2.B", "const": "two"},
            {"name": "e2.A", "const": "other"},
        ],
        event_types=[
            {"name": "first", "include": ["System.*", "e1.*"]},
            {
                "name": "second",
                "include": ["System.*", "e2.*"],
                "set": {"System.EventID": 2},
            },
        ],
    )
    assert not check_references(profile)
    seen = {}
    for seed in range(20):
        text = render(profile, seed)
        names = re.findall(r"<Data Name='(\w+)'>", text)
        seen[tuple(names)] = re.search(r"<EventID>(\d+)<", text)[1]
    assert seen == {("A",): "4624", ("B", "A"): "2"}  # each group in its own order


def test_group_wildcard_must_match_a_field():
    profile = make_profile(
        [{"name": "e1.A", "const": "x"}],
        event_types=[{"name": "x", "include": ["System.*", "nope.*"]}],
    )
    assert [i.message for i in check_references(profile)] == ["unknown field 'nope.*'"]


def test_lab_entities_have_consistent_windows_identities():
    first, second = LabEntities(7), LabEntities(7)
    assert first.hosts == second.hosts and first.users == second.users
    host, user = first.pick(0)
    assert host["fqdn"] == f"{host['name']}.corp.example.com"
    assert host["machine_account"] == f"{host['name']}$"
    domain = user["sid"].rsplit("-", 1)[0]
    assert re.fullmatch(r"S-1-5-21-\d+-\d+-\d+", domain)
    assert {u["sid"].rsplit("-", 1)[0] for u in first.users} == {domain}  # one domain
    assert len({u["sid"] for u in first.users}) == len(first.users)  # one SID per user
    assert user["admin_sid"] == f"{domain}-1121" and user["admin_account"] == "it.admin"
    assert 500 <= host["lsass_pid"] <= 900
