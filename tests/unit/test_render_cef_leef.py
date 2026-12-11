"""CEF and LEEF bodies: escaping, parsing back, profile checks, shape check, retime, scaffold."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.env.lab_default import Device
from synthlog.errors import InputError, ValidationFailed
from synthlog.pipeline.fire import render_lines
from synthlog.pipeline.retime import Retimer
from synthlog.profiles import loader
from synthlog.profiles.scaffold import SampleText, build_draft
from synthlog.profiles.schema import (
    CefBody,
    LeefBody,
    Profile,
    check_references,
    leef_delimiter,
)
from synthlog.render.engine import Engine
from synthlog.render.formats.cef import escape_extension, escape_header, format_cef
from synthlog.render.formats.leef import format_leef
from synthlog.validate.parsers.cef import CefParseError, parse_cef
from synthlog.validate.parsers.leef import LeefParseError, parse_leef

ROOT = Path(__file__).parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "profiles" / "examplecorp" / "gateway"
WHEN = datetime(2026, 11, 30, 7, 0, 0, tzinfo=UTC)
DEVICE = Device(id="gw-lab-01", hostname="GW-LAB-01", serial="GW0123456789", source_ip="192.0.2.5")
ACTIVITY: dict[str, Any] = {"src.ip": "198.51.100.1", "dst.ip": "203.0.113.1"}
runner = CliRunner()

CEF = CefBody(type="cef")
HEADER = ["ExampleCorp", "Gateway", "1.0", "100", "Name", 5]


def pairs(text: str, body: Any = CEF) -> list[tuple[str, str]]:
    parse = parse_cef if isinstance(body, CefBody) else parse_leef
    return [(p.key, p.value) for p in parse(text, body)]


# --- CEF escaping -----------------------------------------------------------------------------


def test_cef_header_escapes_pipe_and_backslash_only():
    assert escape_header(r"a|b\c=d e") == r"a\|b\\c=d e"  # `=` and spaces stay in the header
    assert escape_header("one\ntwo\r\nthree") == "one two  three"  # header has no line breaks


def test_cef_extension_escapes_equals_backslash_and_line_breaks():
    assert escape_extension(r"a=b\c|d e") == r"a\=b\\c|d e"  # a pipe is not escaped here
    assert escape_extension("l1\nl2\rl3") == r"l1\nl2\rl3"


def test_cef_line_as_written():
    header = ["Example|Corp", "Gate\\way", "1.0", "100", "Name | x", 5]
    line = format_cef(CEF, header, [("msg", "a=b\\c\nd | e"), ("src", "192.0.2.1")])
    assert line == (
        r"CEF:0|Example\|Corp|Gate\\way|1.0|100|Name \| x|5|msg=a\=b\\c\nd | e src=192.0.2.1"
    )


def test_cef_version_1():
    assert format_cef(CefBody(type="cef", version=1), HEADER, []).startswith("CEF:1|ExampleCorp")


@pytest.mark.parametrize("severity", [0, 10, "7", "Low", "Medium", "High", "Very-High", "Unknown"])
def test_cef_severity_accepted(severity):
    assert format_cef(CEF, [*HEADER[:5], severity], []).split("|")[6] == str(severity)


@pytest.mark.parametrize("severity", [11, -1, "5.0", "critical", "", None, "very-high"])
def test_cef_severity_rejected_at_render(severity):
    with pytest.raises(InputError, match="CEF severity"):
        format_cef(CEF, [*HEADER[:5], severity], [])


def test_cef_header_names_can_be_remapped():
    body = CefBody.model_validate({"type": "cef", "header": {"name": "title", "severity": "sev"}})
    assert body.header_fields == [
        "deviceVendor",
        "deviceProduct",
        "deviceVersion",
        "deviceEventClassId",
        "title",
        "sev",
    ]


# --- CEF round trip ---------------------------------------------------------------------------

VALUES = [
    "plain",
    "has spaces inside",
    "equals = sign and a == pair",
    "back\\slash and \\\\ double",
    "ends with backslash\\",
    "pipe | in extension",
    "line\nbreak\r\nand cr",
    "a\\nb literal backslash n",
    "key=val looking text",
    "unicode café 日本語",
    "",
]


@pytest.mark.parametrize("value", VALUES)
def test_cef_extension_value_round_trip(value):
    line = format_cef(CEF, HEADER, [("a", "1"), ("msg", value), ("z", "last")])
    assert "\n" not in line and "\r" not in line
    assert pairs(line)[6:] == [("a", "1"), ("msg", value), ("z", "last")]


def test_cef_last_value_round_trip_without_trailing_space():
    line = format_cef(CEF, HEADER, [("a", "x"), ("msg", "last value=1")])
    assert pairs(line)[-1] == ("msg", "last value=1")


def test_cef_header_round_trip():
    header = ["Ex|Corp", "G\\w", "v|1\\", "id|7", "Na|me\\|x", "Very-High"]
    line = format_cef(CEF, header, [("k", "v")])
    names = CEF.header_fields
    assert pairs(line)[:6] == list(zip(names, header, strict=True))


def test_cef_value_with_trailing_spaces_before_next_key():
    # extra spaces before a key belong to the previous value (the standard)
    parsed = pairs("CEF:0|a|b|c|d|e|1|k=v   next=1")
    assert parsed[-2:] == [("k", "v  "), ("next", "1")]


def test_cef_multi_word_value_runs_to_the_next_key():
    parsed = pairs("CEF:0|a|b|c|d|e|1|filePath=/user/my file name.txt act=blocked a | b")
    assert parsed[-2:] == [("filePath", "/user/my file name.txt"), ("act", "blocked a | b")]


def test_cef_empty_extension_and_empty_value():
    assert pairs("CEF:0|a|b|c|d|e|1|") == [
        (n, v) for n, v in zip(CEF.header_fields, "abcde1", strict=True)
    ]
    assert pairs("CEF:0|a|b|c|d|e|1|k= j=2")[-2:] == [("k", ""), ("j", "2")]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("CEF:0|a|b|c|d|e", "header fields"),
        ("LEEF:1.0|a|b|c|d|e|1|", "CEF:<version>"),
        ("CEF:0|a|b|c|d|e|1|just text", "no key=value"),
        ("CEF:0|a|b|c|d|e|1|junk k=v", "before the first key"),
        ("CEF:0|a|b|c|d|e|1|a=b=c", "missing space"),
        ("CEF:0|a|b|c|d|e|1|=v", "empty key"),
    ],
)
def test_cef_parse_errors(text, message):
    with pytest.raises(CefParseError, match=message):
        parse_cef(text, CEF)


# --- LEEF -------------------------------------------------------------------------------------

LEEF_HEADER = ["ExampleCorp", "Gateway", "1.0", "evt"]


def leef(version: str = "2.0", delimiter: str = "\t", attrs=(("a", "1"), ("b", "2")), header=None):
    body = LeefBody.model_validate({"type": "leef", "version": version, "delimiter": delimiter})
    return format_leef(body, header or LEEF_HEADER, list(attrs))


def test_leef_1_0_is_tab_separated_with_no_delimiter_field():
    assert leef("1.0") == "LEEF:1.0|ExampleCorp|Gateway|1.0|evt|a=1\tb=2"


@pytest.mark.parametrize(
    ("delimiter", "written", "char"),
    [
        ("\t", "x09", "\t"),  # the default: the tab is written as a hex code
        ("x09", "x09", "\t"),
        ("0x09", "0x09", "\t"),
        ("^", "^", "^"),
        ("x5E", "x5E", "^"),
        ("0x5e", "0x5e", "^"),
        (",", ",", ","),
        ("|", "x7C", "|"),  # a pipe cannot sit in the header as itself
        (" ", "x20", " "),
        ("¦", "¦", "¦"),
    ],
)
def test_leef_2_0_delimiter_forms(delimiter, written, char):
    line = leef("2.0", delimiter)
    assert line == f"LEEF:2.0|ExampleCorp|Gateway|1.0|evt|{written}|a=1{char}b=2"
    body = LeefBody.model_validate({"type": "leef", "delimiter": delimiter})
    assert pairs(line, body) == [
        ("vendor", "ExampleCorp"),
        ("product", "Gateway"),
        ("version", "1.0"),
        ("eventId", "evt"),
        ("a", "1"),
        ("b", "2"),
    ]


def test_leef_delimiter_comes_from_the_line_not_the_body():
    parsed = pairs("LEEF:2.0|v|p|1|e|;|a=1;b=x y", LeefBody(type="leef"))
    assert parsed[-2:] == [("a", "1"), ("b", "x y")]
    assert pairs("LEEF:2.0|v|p|1|e||a=1\tb=2", LeefBody(type="leef"))[-2:] == [
        ("a", "1"),
        ("b", "2"),
    ]


@pytest.mark.parametrize(
    ("text", "char"),
    [("x09", "\t"), ("0x09", "\t"), ("x5E", "^"), ("0X5e", "^"), ("x00A6", "¦"), ("^", "^")],
)
def test_leef_delimiter_parsing(text, char):
    assert leef_delimiter(text) == char


@pytest.mark.parametrize("text", ["", "ab", "xZZ", "x12345", "0x", "x00", "xD800"])
def test_leef_delimiter_rejected(text):
    with pytest.raises(ValueError):
        leef_delimiter(text)


def test_leef_body_rejects_bad_delimiters_and_versions():
    with pytest.raises(ValidationError, match="tab"):
        LeefBody(type="leef", version="1.0", delimiter="^")
    with pytest.raises(ValidationError, match="'='"):
        LeefBody(type="leef", delimiter="=")
    with pytest.raises(ValidationError, match="delimiter"):
        LeefBody(type="leef", delimiter="abc")
    assert LeefBody(type="leef", version="1.0", delimiter="x09").delimiter_char == "\t"
    assert LeefBody.model_validate({"type": "leef", "version": 2.0}).version == "2.0"  # YAML float


def test_leef_has_no_escaping_so_unsafe_characters_are_replaced():
    # the delimiter in a value becomes a space; line breaks too; `=` and `|` stay
    line = leef("2.0", "^", [("msg", "a^b\nc\r\nd=e|f"), ("k", "v")])
    assert line.endswith("|^|msg=a b c  d=e|f^k=v")
    # a space delimiter cannot be replaced by a space
    assert leef("2.0", " ", [("msg", "a b"), ("k", "v")]).endswith("|x20|msg=a_b k=v")
    # `|` in a header field would break the header: it becomes `/`
    header = ["Ex|Corp", "Ga|te", "1|0", "e|v"]
    assert leef("2.0", header=header).startswith("LEEF:2.0|Ex/Corp|Ga/te|1/0|e/v|")
    assert leef("1.0", header=header).startswith("LEEF:1.0|Ex/Corp|Ga/te|1/0|e/v|a=1")


@pytest.mark.parametrize("delimiter", ["\t", "^", ",", "x7C"])
def test_leef_round_trip_keeps_values_that_survive(delimiter):
    body = LeefBody.model_validate({"type": "leef", "delimiter": delimiter})
    values = ["plain", "has spaces", "key=value=x", "back\\slash", "pipe|in|value", ""]
    if delimiter == "x7C":  # the delimiter itself cannot stay in a value
        values[4] = "pipe in value"
    attrs = [(f"k{i}", v) for i, v in enumerate(values)]
    line = format_leef(body, LEEF_HEADER, attrs)
    assert pairs(line, body)[4:] == attrs
    assert pairs(leef("1.0", attrs=attrs), LeefBody(type="leef", version="1.0"))[4:] == attrs


def test_leef_event_id_limit():
    with pytest.raises(InputError, match="255"):
        leef(header=["v", "p", "1", "x" * 256])
    assert leef(header=["v", "p", "1", "x" * 255])


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("LEEF:1.0|a|b|c", "header parts"),
        ("LEEF:3.0|a|b|c|d|", "LEEF:1.0"),
        ("CEF:0|a|b|c|d|e|1|", "LEEF:1.0"),
        ("LEEF:2.0|a|b|c|d|^", "6 '|'"),
        ("LEEF:2.0|a|b|c|d|zz|k=v", "bad delimiter"),
        ("LEEF:1.0|a|b|c|d|no equals here", "key=value"),
    ],
)
def test_leef_parse_errors(text, message):
    with pytest.raises(LeefParseError, match=message):
        parse_leef(text, LeefBody(type="leef"))


# --- profiles: mapping and load-time checks ---------------------------------------------------


def profile_data(
    body: dict[str, Any], fields: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    return {
        "id": "acme.box.log",
        "vendor": "Acme",
        "product": "Box",
        "log_type": "log",
        "provenance": {"samples": ["synthlog:samples/x.log"]},
        "format": {"body": body},
        "fields": fields
        or [
            {"name": "deviceVendor", "const": "Acme"},
            {"name": "deviceProduct", "const": "Box"},
            {"name": "deviceVersion", "const": "1"},
            {"name": "deviceEventClassId", "const": "7"},
            {"name": "name", "const": "N"},
            {"name": "severity", "const": 5},
            {"name": "msg", "from": "activity.msg"},
            {"name": "opt", "from": "activity.opt", "optional": True},
            {"name": "tail", "const": "t"},
        ],
    }


def render(data: dict[str, Any], activity: dict[str, Any] | None = None) -> str:
    profile = Profile.model_validate(data)
    assert check_references(profile) == []
    return Engine(profile, random.Random(1)).render(DEVICE, activity or ACTIVITY, WHEN).line


def test_cef_profile_default_names_go_to_the_header():
    line = render(profile_data({"type": "cef"}), {"msg": "a=b", "opt": None})
    assert line == r"CEF:0|Acme|Box|1|7|N|5|msg=a\=b tail=t"  # `opt` is omitted, as in KV


def test_cef_profile_empty_required_value_stays_and_optional_one_is_written_when_set():
    line = render(profile_data({"type": "cef"}), {"msg": None, "opt": "x"})
    assert line == "CEF:0|Acme|Box|1|7|N|5|msg= opt=x tail=t"


def test_cef_profile_custom_header_mapping_and_internal_field():
    fields = [
        {"name": "v", "const": "V|1"},
        {"name": "p", "const": "P"},
        {"name": "ver", "const": "2"},
        {"name": "cls", "const": "9"},
        {"name": "title", "const": "T"},
        {"name": "sev", "const": "High"},
        {"name": "hidden", "const": "no", "internal": True},
        {"name": "msg", "const": "m"},
    ]
    header = {
        "device_vendor": "v",
        "device_product": "p",
        "device_version": "ver",
        "device_event_class_id": "cls",
        "name": "title",
        "severity": "sev",
    }
    line = render(profile_data({"type": "cef", "version": 1, "header": header}, fields))
    assert line == r"CEF:1|V\|1|P|2|9|T|High|msg=m"


def test_leef_profile_mapping():
    fields = [
        {"name": "vendor", "const": "Acme"},
        {"name": "product", "const": "Box"},
        {"name": "version", "const": "1"},
        {"name": "eventId", "const": "e1"},
        {"name": "src", "from": "activity.src.ip"},
        {"name": "note", "const": "a^b"},
    ]
    line = render(profile_data({"type": "leef", "delimiter": "^"}, fields))
    assert line == "LEEF:2.0|Acme|Box|1|e1|^|src=198.51.100.1^note=a b"
    line = render(profile_data({"type": "leef", "version": "1.0"}, fields))
    assert line == "LEEF:1.0|Acme|Box|1|e1|src=198.51.100.1\tnote=a^b"


def test_rfc3164_envelope_in_front_of_cef():
    data = profile_data({"type": "cef"})
    data["format"]["envelope"] = {"type": "rfc3164", "facility": 16, "severity": 6}
    line = render(data, {"msg": "x"})
    assert line == "<134>Nov 30 07:00:00 GW-LAB-01 CEF:0|Acme|Box|1|7|N|5|msg=x tail=t"


def test_event_type_can_leave_a_header_field_empty():
    data = profile_data({"type": "cef"})
    data["event_types"] = [{"name": "a", "exclude": ["deviceVersion"]}]
    assert render(data, {"msg": "x"}) == "CEF:0|Acme|Box||7|N|5|msg=x tail=t"


def problems(data: dict[str, Any]) -> list[tuple[str, str]]:
    return [(i.path, i.message) for i in check_references(Profile.model_validate(data))]


def test_missing_header_field_names_the_yaml_path():
    fields = [{"name": "msg", "const": "m"}]
    found = problems(profile_data({"type": "cef"}, fields))
    assert (
        "format.body.header.device_vendor",
        "header field 'deviceVendor' is not one of the profile fields",
    ) in found
    assert len(found) == 6
    found = problems(profile_data({"type": "leef", "header": {"vendor": "nope"}}, fields))
    assert [p for p, _ in found] == [
        "format.body.header.vendor",
        "format.body.header.product",
        "format.body.header.version",
        "format.body.header.event_id",
    ]


def test_missing_header_field_in_a_representation_path():
    data = profile_data({"type": "cef"})
    data["representations"] = [{"name": "second", "body": {"type": "leef"}}]
    assert problems(data)[0][0] == "representations[0].body.header.vendor"


@pytest.mark.parametrize(
    ("severity", "bad"),
    [
        ({"const": 11}, ["11"]),
        ({"const": "critical"}, ["critical"]),
        ({"enum": [1, 5, "Huge"]}, ["Huge"]),
        ({"from": "activity.sev", "map": {"a": 3, "b": 12}}, ["12"]),
        ({"const": "Very-High"}, []),
        ({"enum": [0, 10, "Low"]}, []),
        ({"gen": "int", "args": {"min": 1, "max": 99}}, []),  # only known at render time
    ],
)
def test_cef_severity_checked_at_load_when_known(severity, bad):
    data = profile_data({"type": "cef"})
    data["fields"][5] = {"name": "severity", **severity}
    found = problems(data)
    assert [m.split("'")[1] for _, m in found] == bad
    assert all(p == "fields[5]" for p, _ in found)


def test_cef_severity_in_event_type_override_is_checked():
    data = profile_data({"type": "cef"})
    data["event_types"] = [{"name": "a", "set": {"severity": 42}}]
    assert problems(data)[0][0] == "event_types[0].set.severity"


def test_extension_key_rules():
    data = profile_data({"type": "cef"})
    data["fields"].append({"name": "bad=key", "const": "x"})
    assert problems(data) == [("fields[9].name", "a CEF key cannot contain '=': 'bad=key'")]
    fields = [{"name": n, "const": "x"} for n in ("vendor", "product", "version", "eventId", "a^b")]
    found = problems(profile_data({"type": "leef", "delimiter": "^"}, fields))
    assert found == [
        ("fields[4].name", "a LEEF key cannot contain '=' or the attribute delimiter: 'a^b'")
    ]


def test_loader_reports_the_path(tmp_path):
    data = profile_data({"type": "cef"}, [{"name": "msg", "const": "m"}])
    path = tmp_path / "bad.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ValidationFailed) as exc:
        loader.load_file(path)
    assert exc.value.path == "format.body.header.device_vendor"


def test_schema_documents_the_mapping():
    schema = json.dumps(Profile.model_json_schema())
    assert "deviceVendor" in schema and "LEEF" in schema


def test_engine_raises_for_a_severity_it_cannot_write():
    data = profile_data({"type": "cef"})
    data["fields"][5] = {"name": "severity", "from": "activity.sev"}
    with pytest.raises(InputError, match="CEF severity resolved to 'boom'"):
        render(data, {"sev": "boom"})


# --- shape check, retime and scaffold ----------------------------------------------------------


def setup_library(tmp_path, synthlog_home, name: str, edit=None) -> tuple[str, Path]:
    """Library with a fixture profile whose sample file is the profile's own rendered lines."""
    data = yaml.safe_load((FIXTURES / f"{name}.yaml").read_text(encoding="utf-8"))
    # a fetched third-party sample: elastic-integrations@<commit>:<path> lives under `samples`
    path = f"packages/examplecorp/{name}.log"
    data["provenance"]["samples"] = [f"elastic-integrations@7500e656:{path}"]
    if edit:
        edit(data)
    lib = tmp_path / "lib"
    target = lib / "examplecorp" / "gateway" / f"{name}.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    samples = tmp_path / "samples"
    sample = samples / "elastic-integrations" / "7500e656aaaaaaaa" / path
    sample.parent.mkdir(parents=True)
    own = loader.load_file(FIXTURES / f"{name}.yaml")
    lines = render_lines(own, seed=99, start=WHEN, interval=1.0, count=300)
    sample.write_text("\n".join(lines) + "\n", encoding="utf-8")
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(
        f"library: {lib.as_posix()}\nsamples: {samples.as_posix()}\n", encoding="utf-8"
    )
    return f"examplecorp.gateway.{name}", sample


@pytest.mark.parametrize("name", ["cef", "leef"])
def test_shape_check_passes_on_its_own_lines(tmp_path, synthlog_home, name):
    pid, _ = setup_library(tmp_path, synthlog_home, name)
    result = runner.invoke(app, ["profile", "validate", pid, "--json"])
    assert result.exit_code == 0, result.stdout + result.stderr
    data = json.loads(result.stdout)["data"]
    assert data["passed"] and data["issues"] == []
    assert data["samples"][0]["selected"] == 300


def kinds(result) -> set[tuple[str, str]]:
    return {(i["kind"], i["key"]) for i in json.loads(result.stdout)["data"]["issues"]}


def test_shape_check_cef_reports_header_extension_and_order_changes(tmp_path, synthlog_home):
    def edit(data):
        fields = data["fields"]
        fields[2]["const"] = "9.9.9"  # a header value that looks like a different shape
        fields.append({"name": "invented", "const": "x"})
        i = next(n for n, f in enumerate(fields) if f["name"] == "src")
        j = next(n for n, f in enumerate(fields) if f["name"] == "dst")
        fields[i], fields[j] = fields[j], fields[i]

    pid, _ = setup_library(tmp_path, synthlog_home, "cef", edit)
    result = runner.invoke(app, ["profile", "validate", pid, "--json"])
    assert result.exit_code == 1
    found = kinds(result)
    assert ("unknown_key", "invented") in found
    assert ("order", "src,dst") in found


def test_shape_check_reports_a_missing_header_in_the_sample_as_parse_failure(
    tmp_path, synthlog_home
):
    pid, sample = setup_library(tmp_path, synthlog_home, "cef")
    lines = sample.read_text(encoding="utf-8").splitlines()
    sample.write_text(
        "\n".join(x.replace("CEF:0|ExampleCorp|", "CEF:0|") for x in lines) + "\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["profile", "validate", pid, "--json"])
    assert result.exit_code == 1  # a broken header leaves no usable reference line or shape
    assert json.loads(result.stdout)["data"]["passed"] is False


def test_shape_check_leef_header_shape_change(tmp_path, synthlog_home):
    def edit(data):
        next(f for f in data["fields"] if f["name"] == "vendor")["const"] = "12345"

    pid, _ = setup_library(tmp_path, synthlog_home, "leef", edit)
    result = runner.invoke(app, ["profile", "validate", pid, "--json"])
    assert result.exit_code == 1
    assert ("value_shape", "vendor") in kinds(result)


def test_parse_failure_of_a_rendered_line_is_reported(tmp_path, synthlog_home, monkeypatch):
    from synthlog.validate import shape

    pid, _ = setup_library(tmp_path, synthlog_home, "cef")
    real = shape.render_lines
    monkeypatch.setattr(
        shape, "render_lines", lambda *a, **k: [x.replace("|3|", "|") for x in real(*a, **k)]
    )
    result = runner.invoke(app, ["profile", "validate", pid, "--json"])
    assert result.exit_code == 1
    assert ("parse", "line") in kinds(result)


@pytest.mark.parametrize("name", ["cef", "leef"])
def test_retime_moves_every_time_value_and_nothing_else(name):
    profile = loader.load_file(FIXTURES / f"{name}.yaml")
    retimer = Retimer(profile)
    lines = render_lines(profile, seed=3, start=WHEN, interval=1.0, count=20)
    delta = timedelta(days=2, hours=3, seconds=17)
    field = "rt" if name == "cef" else "devTime"
    body = CEF if name == "cef" else LeefBody(type="leef", delimiter="^")
    for line in lines:
        times = retimer.analyze(line)
        assert times is not None
        moved = retimer.render(line, times, delta)
        assert moved != line
        old, new = dict(pairs_of(line, body)), dict(pairs_of(moved, body))
        assert int(new[field]) - int(old[field]) == int(delta.total_seconds() * 1000)
        if name == "cef":
            assert int(new["start"]) - int(old["start"]) == int(delta.total_seconds() * 1000)
        rest_old = {k: v for k, v in old.items() if k not in ("rt", "start", "devTime")}
        rest_new = {k: v for k, v in new.items() if k not in ("rt", "start", "devTime")}
        assert rest_old == rest_new
        assert moved.startswith(
            "<134>Dec  "
        )  # the syslog header moved by the same delta (Nov 30 + 2d)


def pairs_of(line: str, body: Any) -> list[tuple[str, str]]:
    from synthlog.validate.parsers import envelope

    return pairs(envelope.split(line).body, body)


def test_retime_with_iso_time_in_the_extension():
    data = profile_data({"type": "cef"})
    data["fields"][6] = {"name": "msg", "gen": "time.iso"}
    profile = Profile.model_validate(data)
    line = Engine(profile, random.Random(1)).render(DEVICE, ACTIVITY, WHEN).line
    retimer = Retimer(profile)
    times = retimer.analyze(line)
    assert times is not None
    assert "msg=2026-11-30T07:00:00.000Z" in line
    assert "msg=2026-12-01T07:00:00.000Z" in retimer.render(line, times, timedelta(days=1))


def test_scaffold_refuses_cef_and_leef_samples():
    for text in (
        "CEF:0|a|b|c|d|e|1|k=v\n",
        "<134>Nov 30 07:00:00 host LEEF:1.0|a|b|c|d|k=v\n",
    ):
        with pytest.raises(InputError, match="CEF or LEEF samples yet"):
            build_draft([SampleText(ref="synthlog:samples/x.log", text=text)], "a.b.c")


def test_golden_fixture_profiles_load_clean():
    for name in ("cef", "leef"):
        assert check_references(loader.load_file(FIXTURES / f"{name}.yaml")) == []
