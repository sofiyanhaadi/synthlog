"""JSON body: formatter, `list` / `object` value sources, parser, and the lab entities."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from synthlog.env.lab_default import Device, LabEntities, lab_device
from synthlog.errors import InputError
from synthlog.pipeline.fire import render_lines
from synthlog.profiles.schema import JsonBody, Profile, check_references
from synthlog.render.engine import Engine
from synthlog.render.formats.json import JsonItem, build_object, format_json
from synthlog.validate.parsers.json import JsonParseError, parse_json

WHEN = datetime(2026, 11, 30, 6, 42, 18, tzinfo=UTC)
DEVICE = Device(
    id="v1-tenant-01", hostname="V1", serial="V1", source_ip="192.0.2.5", tenant_id="12345"
)
HOST = {"name": "FIN-LT-0231", "guid": "7c1e9a52-0000-4000-8000-000000000001", "ip": "10.20.31.45"}
USER = {"name": "EXAMPLECORP\\finance.user01", "account": "finance.user01"}
START = datetime(2026, 11, 30, 7, 0, tzinfo=UTC)


def js(items: list[JsonItem], **body: Any) -> str:
    return format_json(JsonBody(type="json", **body), items)


def make_profile(fields: list[dict], **overrides: Any) -> Profile:
    data: dict[str, Any] = {
        "id": "acme.box.alert",
        "vendor": "Acme",
        "product": "Box",
        "log_type": "alert",
        "provenance": {"samples": ["synthlog:samples/x.log"]},
        "format": {"envelope": {"type": "none"}, "body": {"type": "json"}},
        "fields": fields,
    }
    data.update(overrides)
    return Profile.model_validate(data)


def render(profile: Profile, activity: dict | None = None, seed: int = 1) -> dict:
    line = (
        Engine(profile, random.Random(seed))
        .render(DEVICE, activity or {}, WHEN, host=HOST, user=USER)
        .line
    )
    return json.loads(line)


# --- formatter ---------------------------------------------------------------------------------


def test_scalars_keep_their_json_types():
    text = js(
        [
            JsonItem("i", "int", "63"),
            JsonItem("f", "float", 2),
            JsonItem("t", "bool", "true"),
            JsonItem("t2", "bool", False),
            JsonItem("s", "str", 7),
            JsonItem("ip", "ip", "10.0.0.1"),
            JsonItem("n", "str", None),
            JsonItem("n2", "int", None),
        ]
    )
    assert text == (
        '{"i":63,"f":2.0,"t":true,"t2":false,"s":"7","ip":"10.0.0.1","n":null,"n2":null}'
    )
    data = json.loads(text)
    assert isinstance(data["i"], int) and isinstance(data["f"], float)
    assert data["t"] is True and data["n"] is None


def test_dotted_names_nest_and_keep_first_seen_order():
    items = [
        JsonItem("a", "int", 1),
        JsonItem("impactScope.desktopCount", "int", 10),
        JsonItem("impactScope.serverCount", "int", 0),
        JsonItem("z", "str", "last"),
        JsonItem("impactScope.deep.x", "str", "v"),
    ]
    assert js(items) == (
        '{"a":1,"impactScope":{"desktopCount":10,"serverCount":0,"deep":{"x":"v"}},"z":"last"}'
    )


def test_lists_and_objects_are_written_as_they_are():
    items = [
        JsonItem("entities", "str", [{"type": "host", "ids": [1, 2], "none": None}, "x", []]),
        JsonItem("empty", "str", {}),
    ]
    assert js(items) == '{"entities":[{"type":"host","ids":[1,2],"none":null},"x",[]],"empty":{}}'


def test_quotes_backslashes_and_control_characters_are_escaped():
    value = 'say "hi" C:\\Windows\\x\nline2\ttab'
    text = js([JsonItem("v", "str", value)])
    assert text == r'{"v":"say \"hi\" C:\\Windows\\x\nline2\ttab"}'
    assert "\n" not in text
    assert json.loads(text)["v"] == value


def test_unicode_is_raw_by_default_and_escaped_on_request():
    item = [JsonItem("v", "str", "café 日本語 😀")]
    assert js(item) == '{"v":"café 日本語 😀"}'
    escaped = js(item, ensure_ascii=True)
    assert escaped.isascii() and json.loads(escaped) == json.loads(js(item))


def test_compact_false_adds_spaces_after_separators():
    assert js([JsonItem("a", "int", 1), JsonItem("b", "int", 2)], compact=False) == (
        '{"a": 1, "b": 2}'
    )


def test_bad_values_and_clashing_paths_are_input_errors():
    with pytest.raises(InputError, match="not a valid int"):
        js([JsonItem("n", "int", "abc")])
    with pytest.raises(InputError, match="not a valid int"):
        js([JsonItem("n", "int", True)])
    with pytest.raises(InputError, match="not a valid bool"):
        js([JsonItem("n", "bool", "maybe")])
    with pytest.raises(InputError, match="plain value"):
        build_object([JsonItem("a", "str", "x"), JsonItem("a.b", "str", "y")])
    with pytest.raises(InputError, match="clashes"):
        build_object([JsonItem("a.b", "str", "y"), JsonItem("a", "str", "x")])
    with pytest.raises(InputError, match="cannot write JSON"):
        js([JsonItem("n", "float", float("nan"))])


# --- parser (inverse) --------------------------------------------------------------------------


def test_parser_names_leaves_by_path_and_marks_strings():
    text = (
        '{"a":1,"b":"1","c":true,"d":null,"e":{"f":[{"g":"x"},{"g":"y","h":[1,2]}],"i":[],"j":{}}}'
    )
    assert [tuple(p) for p in parse_json(text)] == [
        ("a", "1", False),
        ("b", "1", True),
        ("c", "true", False),
        ("d", "null", False),
        ("e.f[].g", "x", True),
        ("e.f[].g", "y", True),
        ("e.f[].h[]", "1", False),
        ("e.f[].h[]", "2", False),
        ("e.i", "[]", False),
        ("e.j", "{}", False),
    ]


@pytest.mark.parametrize("text", ["", "not json", '{"a":', "[1,2]", '"x"', "12"])
def test_parser_rejects_anything_but_an_object(text):
    with pytest.raises(JsonParseError):
        parse_json(text)


# --- profile DSL: list, object, split, omit_empty, internal -------------------------------------


def test_list_and_object_sources_resolve_nested_values():
    profile = make_profile(
        [
            {"name": "host", "from": "host.name"},
            {
                "name": "scope.entities",
                "list": [
                    {
                        "object": {
                            "type": "account",
                            "value": {"from": "user.name"},
                            "ids": [1, 2],
                            "related": [{"from": "host.guid"}],
                            "none": [],
                        }
                    },
                    {"object": {"name": {"from": "event.host"}, "ips": [{"from": "host.ip"}]}},
                ],
            },
        ]
    )
    assert not check_references(profile)
    data = render(profile)
    assert data["scope"]["entities"] == [
        {
            "type": "account",
            "value": "EXAMPLECORP\\finance.user01",
            "ids": [1, 2],
            "related": [HOST["guid"]],
            "none": [],
        },
        {"name": "FIN-LT-0231", "ips": ["10.20.31.45"]},
    ]


def test_nested_event_references_order_the_fields_and_find_cycles():
    ok = make_profile(
        [
            {"name": "a", "list": [{"from": "event.b"}]},
            {"name": "b", "const": "late"},
        ]
    )
    assert render(ok)["a"] == ["late"]
    cyc = make_profile(
        [
            {"name": "a", "list": [{"object": {"x": {"from": "event.b"}}}]},
            {"name": "b", "list": [{"from": "event.a"}]},
        ]
    )
    assert any("cycle" in i.message for i in check_references(cyc))
    unknown = make_profile([{"name": "a", "object": {"x": {"from": "event.nope"}}}])
    assert any("unknown field" in i.message for i in check_references(unknown))
    pool = make_profile([{"name": "a", "list": [{"pool": "nope", "attr": "x"}]}])
    assert any("unknown pool" in i.message for i in check_references(pool))


def test_split_turns_a_pool_string_into_a_list():
    profile = make_profile(
        [
            {"name": "m", "pool": "p", "attr": "ids", "split": ","},
            {"name": "single", "pool": "p", "attr": "one", "split": ","},
        ],
        pools={"p": [{"ids": "V9.T1059.001, V9.T1027", "one": "V9.T1105", "verified": True}]},
    )
    data = render(profile)
    assert data["m"] == ["V9.T1059.001", "V9.T1027"] and data["single"] == ["V9.T1105"]


def test_omit_empty_drops_a_member_or_item_without_a_value():
    profile = make_profile(
        [
            {
                "name": "o",
                "object": {
                    "kept": {"from": "activity.here"},
                    "gone": {"from": "activity.missing", "omit_empty": True},
                    "blank": {"const": "", "omit_empty": True},
                    "null_kept": {"from": "activity.missing"},
                },
            },
            {
                "name": "l",
                "list": [
                    {"from": "activity.here"},
                    {"from": "activity.missing", "omit_empty": True},
                ],
            },
        ]
    )
    data = render(profile, {"here": "x"})
    assert data["o"] == {"kept": "x", "null_kept": None}
    assert data["l"] == ["x"]


def test_internal_fields_feed_templates_but_are_not_written():
    profile = make_profile(
        [
            {"name": "_n", "internal": True, "gen": "counter", "args": {"width": 5}},
            {"name": "_t", "internal": True, "from": "device.tenant_id"},
            {"name": "id", "template": "WB-{_t}-{_n}"},
            {"name": "link", "template": "https://x.example/?id={id}"},
        ]
    )
    engine = Engine(profile, random.Random(1))
    lines = [engine.render(DEVICE, {}, WHEN).line for _ in range(2)]
    assert lines == [
        '{"id":"WB-12345-00001","link":"https://x.example/?id=WB-12345-00001"}',
        '{"id":"WB-12345-00002","link":"https://x.example/?id=WB-12345-00002"}',
    ]


def test_optional_field_with_no_value_is_left_out_and_required_one_is_null():
    profile = make_profile(
        [
            {"name": "a.opt", "from": "activity.missing", "optional": True},
            {"name": "a.req", "from": "activity.missing"},
        ]
    )
    assert render(profile) == {"a": {"req": None}}


def test_a_source_is_still_needed_and_only_one_is_allowed():
    with pytest.raises(ValidationError, match="only one value source"):
        make_profile([{"name": "a", "const": 1, "list": [1]}])
    with pytest.raises(ValidationError, match="only one value source"):
        make_profile([{"name": "a", "list": [1], "object": {"x": 1}}])
    with pytest.raises(ValidationError, match="needs a value source"):
        make_profile([{"name": "a", "split": ","}])


def test_every_rendered_line_parses_and_special_characters_survive():
    nasty = 'He said "stop" \\ path C:\\Temp\\x é 日本語'
    profile = make_profile(
        [
            {"name": "n", "type": "int", "gen": "int", "args": {"min": 0, "max": 9}},
            {"name": "s", "pool": "p", "attr": "text"},
            {"name": "obj", "object": {"s": {"from": "event.s"}, "arr": [{"from": "event.s"}]}},
        ],
        pools={"p": [{"text": nasty, "verified": True}]},
    )
    engine = Engine(profile, random.Random(5))
    for _ in range(20):
        line = engine.render(DEVICE, {}, WHEN).line
        assert "\n" not in line
        data = json.loads(line)
        assert data["s"] == nasty and data["obj"] == {"s": nasty, "arr": [nasty]}
        assert dict((p.key, p.value) for p in parse_json(line))["obj.s"] == nasty


def test_json_schema_options_default_to_compact_raw_unicode():
    body = JsonBody(type="json")
    assert body.compact and not body.ensure_ascii


# --- time and counter generator arguments ------------------------------------------------------


def test_time_offset_and_jitter_shift_the_event_time():
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    profile = make_profile(
        [
            {"name": "now", "gen": "time.utc", "fmt": fmt},
            {"name": "later", "gen": "time.utc", "fmt": fmt, "args": {"offset_s": 60}},
            {"name": "ms", "gen": "time.iso", "args": {"offset_s": -300, "jitter_s": 120}},
        ]
    )
    for seed in range(20):
        data = render(profile, seed=seed)
        assert data["now"] == "2026-11-30T06:42:18Z" and data["later"] == "2026-11-30T06:43:18Z"
        shifted = datetime.fromisoformat(data["ms"].replace("Z", "+00:00"))
        assert 300 - 120 < (WHEN - shifted).total_seconds() <= 300
        assert data["ms"].endswith("Z") and len(data["ms"]) == 24


def test_jitter_only_draws_from_the_rng_when_asked():
    plain = make_profile([{"name": "t", "gen": "time.utc"}, {"name": "r", "gen": "int"}])
    again = make_profile(
        [{"name": "t", "gen": "time.utc", "args": {"offset_s": 5}}, {"name": "r", "gen": "int"}]
    )
    assert render(plain)["r"] == render(again)["r"]


# --- lab entities and the Vision One tenant ----------------------------------------------------


def test_lab_entities_are_private_rfc1918_and_stable():
    first, second = LabEntities(7), LabEntities(7)
    assert first.hosts == second.hosts and first.users == second.users
    assert LabEntities(8).hosts != first.hosts
    for host, user in (first.pick(i) for i in range(12)):
        assert host["ip"].startswith("10.20.")
        assert user["name"] == f"EXAMPLECORP\\{user['account']}"
        assert len(host["guid"]) == 36
    assert first.pick(0) == first.pick(len(first.hosts))  # cycles


def test_lab_device_for_vision_one_has_a_tenant_only_there():
    profile = make_profile([{"name": "a", "const": 1}], product="Trend Micro Vision One")
    device = lab_device(profile, random.Random(1))
    assert device.id == "v1-tenant-01" and device.tenant_id.isdigit()
    assert len(device.tenant_id) == 5
    other = lab_device(make_profile([{"name": "a", "const": 1}]), random.Random(1))
    assert other.tenant_id == ""


def test_fire_gives_every_json_profile_host_user_and_process_values():
    profile = make_profile(
        [
            {"name": "host", "from": "host.name"},
            {"name": "user", "from": "user.name"},
            {"name": "cmd", "from": "activity.command_line"},
            {"name": "detect", "from": "activity.detect"},
        ]
    )
    lines = [
        json.loads(x) for x in render_lines(profile, seed=3, start=START, interval=1.0, count=12)
    ]
    assert len({(x["host"], x["user"]) for x in lines}) == 6  # six lab hosts
    assert {x["detect"] for x in lines} == {
        "Credential Dumping via Mimikatz",
        "Suspicious Encoded PowerShell Spawned by Office Application",
    }
    for x in lines:
        department = x["user"].split("\\")[1].split(".")[0]
        assert x["host"].split("-")[0] == department[:3].upper()  # the host is the user's
        assert x["cmd"]
