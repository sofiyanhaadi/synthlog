"""`synthlog profile validate`: parsers, reference selection and the shape check."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.profiles.schema import KvBody
from synthlog.validate.parsers import envelope
from synthlog.validate.parsers.kv import KvParseError, parse_kv

ROOT = Path(__file__).parents[2]
FIXTURE = ROOT / "tests" / "fixtures" / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
OWN_SAMPLE = ROOT / "samples" / "fortinet_fortigate" / "log" / "utm-ips-log4shell.log"
PID = "fortinet.fortigate.utm_ips"
COMMIT = "7500e656"
ELASTIC_PATH = "packages/fortinet_fortigate/data_stream/log/_dev/test/pipeline/elastic-like.log"
ELASTIC_REF = f"elastic-integrations@{COMMIT}:{ELASTIC_PATH}"
BUNDLED_REF = "synthlog:samples/fortinet_fortigate/log/utm-ips-log4shell.log"
runner = CliRunner()

IPS_LINE = (
    'date=2026-03-01 time=10:00:00 devname="FGT-A" devid="FG100FTK23000009" '
    'eventtime=1772359200000000000 tz="+0100" logid="0419016384" type="utm" subtype="ips" '
    'level="alert" srcip=203.0.113.9 dstip=10.0.0.5 action="dropped" '
    'attack="Some.Attack" attackid=12345 url="/x"'
)
TRAFFIC_LINE = (
    'date=2026-03-01 time=10:00:01 devname="FGT-A" devid="FG100FTK23000009" '
    'eventtime=1772359201000000000 tz="+0100" logid="0000000013" type="traffic" '
    'subtype="forward" level="notice" srcip=10.0.0.9 dstip=8.8.8.8 action="accept" '
    "bytes=1234 extra=1"
)


def _body() -> KvBody:
    return KvBody(type="kv")


# --- parsers ------------------------------------------------------------------------------


def test_envelope_pri_and_none():
    assert envelope.split("<185>date=1") == ("pri", "date=1")
    assert envelope.split("date=1") == ("none", "date=1")


def test_kv_quoted_values_with_separators_and_escapes():
    text = r'a=1 b="x y=z" c="say \"hi\" now" d= e="" f=bare=with=equals'
    pairs = parse_kv(text, _body())
    assert [(p.key, p.value, p.quoted) for p in pairs] == [
        ("a", "1", False),
        ("b", "x y=z", True),
        ("c", 'say "hi" now', True),
        ("d", "", False),
        ("e", "", True),
        ("f", "bare=with=equals", False),
    ]


def test_kv_custom_separators_prefix_suffix():
    body = KvBody(type="kv", pair_sep="|", assign=":", prefix="[", suffix="]")
    pairs = parse_kv('[a:1|b:"x|y"]', body)
    assert [(p.key, p.value) for p in pairs] == [("a", "1"), ("b", "x|y")]


@pytest.mark.parametrize(
    ("text", "position"),
    [("a=1 broken b=2", 4), ('a="open', 2), ('a="x"y', 5), ("=v", 0)],
)
def test_kv_parse_errors_carry_position(text, position):
    with pytest.raises(KvParseError) as exc:
        parse_kv(text, _body())
    assert exc.value.position == position
    assert f"position {position}" in str(exc.value)


# --- shape check --------------------------------------------------------------------------


def _setup(tmp_path, synthlog_home, *, edit=None, elastic_lines=None, select=None) -> Path:
    """Library with the fixture, a fake fetched Elastic sample and config.yaml pointing there."""
    samples = tmp_path / "samples"
    sample_file = samples / "elastic-integrations" / "7500e656aaaaaaaa" / ELASTIC_PATH
    sample_file.parent.mkdir(parents=True)
    lines = elastic_lines if elastic_lines is not None else [TRAFFIC_LINE, IPS_LINE]
    sample_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    data = yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))
    data["provenance"]["samples"] = [ELASTIC_REF, BUNDLED_REF]
    if select is not None:
        data["provenance"]["select"] = select
    if edit:
        edit(data)
    lib = tmp_path / "lib"
    target = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    target.write_bytes(yaml.safe_dump(data, sort_keys=False).encode("utf-8"))
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(
        f"library: {lib.as_posix()}\nsamples: {samples.as_posix()}\n", encoding="utf-8"
    )
    return target


def validate(*args: str):
    return runner.invoke(app, ["profile", "validate", PID, *args])


def _kinds(result) -> set[tuple[str, str]]:
    data = json.loads(result.stdout)["data"]
    return {(i["kind"], i["key"]) for i in data["issues"]}


def test_matching_reference_passes(tmp_path, synthlog_home):
    _setup(tmp_path, synthlog_home)
    result = validate("--json")
    assert result.exit_code == 0, result.stdout + result.stderr
    data = json.loads(result.stdout)["data"]
    assert data["passed"] and data["issues"] == [] and data["events"] == 200
    # traffic line filtered out of the first sample; the bundled sample is selected fully
    assert [(s["lines"], s["selected"]) for s in data["samples"]] == [(2, 1), (1, 1)]


def test_text_output_passed(tmp_path, synthlog_home):
    _setup(tmp_path, synthlog_home)
    result = validate()
    assert result.exit_code == 0
    assert result.stdout.strip().splitlines()[-1] == "passed"


def test_swapped_fields_report_order(tmp_path, synthlog_home):
    def swap(data):
        f = data["fields"]
        i, j = (next(n for n, x in enumerate(f) if x["name"] == k) for k in ("srcip", "dstip"))
        f[i], f[j] = f[j], f[i]

    _setup(tmp_path, synthlog_home, edit=swap)
    result = validate("--json")
    assert result.exit_code == 1
    assert ("order", "srcip,dstip") in _kinds(result)
    text = validate()
    assert text.exit_code == 1
    assert "order: 'dstip' comes before 'srcip'" in text.stderr
    assert "failed:" in text.stderr


def test_wrong_date_format_is_value_shape(tmp_path, synthlog_home):
    def edit(data):
        data["fields"][0]["fmt"] = "%d/%m/%Y"

    _setup(tmp_path, synthlog_home, edit=edit)
    result = validate("--json")
    assert result.exit_code == 1
    assert ("value_shape", "date") in _kinds(result)
    issue = next(i for i in json.loads(result.stdout)["data"]["issues"] if i["key"] == "date")
    assert issue["count"] == 200 and "date" in issue["sample_example"]


def test_invented_field_is_unknown_key(tmp_path, synthlog_home):
    def edit(data):
        data["fields"].append({"name": "invented", "const": "x"})

    _setup(tmp_path, synthlog_home, edit=edit)
    result = validate("--json")
    assert result.exit_code == 1
    assert ("unknown_key", "invented") in _kinds(result)


def test_quote_change_is_value_shape(tmp_path, synthlog_home):
    def edit(data):
        next(f for f in data["fields"] if f["name"] == "devname")["quote"] = "never"

    _setup(tmp_path, synthlog_home, edit=edit)
    result = validate("--json")
    assert result.exit_code == 1
    assert ("value_shape", "devname") in _kinds(result)


def test_missing_common_key_unless_optional(tmp_path, synthlog_home):
    def drop(data):
        data["fields"] = [f for f in data["fields"] if f["name"] != "attack"]

    _setup(tmp_path, synthlog_home, edit=drop)
    assert ("missing_key", "attack") in _kinds(validate("--json"))


def test_removed_envelope_is_reported(tmp_path, synthlog_home):
    def edit(data):
        data["format"]["envelope"] = {"type": "none"}

    _setup(tmp_path, synthlog_home, edit=edit)
    result = validate("--json")
    assert result.exit_code == 1
    assert ("envelope", "envelope") in _kinds(result)


def test_samples_without_envelope_impose_nothing(tmp_path, synthlog_home):
    def edit(data):
        data["format"]["envelope"] = {"type": "none"}
        data["provenance"]["samples"] = [ELASTIC_REF]

    _setup(tmp_path, synthlog_home, edit=edit)
    assert validate("--json").exit_code == 0


def test_select_matching_nothing_fails_with_path(tmp_path, synthlog_home):
    _setup(tmp_path, synthlog_home, select={"type": "nope"})
    result = validate("--json")
    assert result.exit_code == 1
    doc = json.loads(result.stdout)
    assert doc["error"]["path"] == "provenance.select"
    assert doc["data"]["samples"][0]["selected"] == 0


def test_unparseable_sample_line_is_only_a_warning(tmp_path, synthlog_home):
    _setup(tmp_path, synthlog_home, elastic_lines=[TRAFFIC_LINE, "garbage line", IPS_LINE])
    result = validate("--json")
    assert result.exit_code == 0, result.stdout
    data = json.loads(result.stdout)["data"]
    assert data["samples"][0]["unparsed"] == 1
    assert len(data["warnings"]) == 1 and "could not be parsed" in data["warnings"][0]


def test_unresolvable_ref_is_input_error_with_hint(tmp_path, synthlog_home):
    target = _setup(tmp_path, synthlog_home)
    shutil.rmtree(tmp_path / "samples")
    result = validate("--json")
    assert result.exit_code == 2
    assert "synthlog samples fetch" in json.loads(result.stdout)["error"]["message"]
    assert target.exists()


def test_unknown_representation(tmp_path, synthlog_home):
    _setup(tmp_path, synthlog_home)
    assert validate("--representation", "nope").exit_code == 2


def test_mark_flips_draft_and_keeps_other_bytes(tmp_path, synthlog_home):
    target = _setup(tmp_path, synthlog_home, edit=lambda d: d.update(status="draft"))
    before = target.read_bytes()
    assert b"status: draft\n" in before
    result = validate("--mark", "--json")
    assert result.exit_code == 0, result.stdout
    assert json.loads(result.stdout)["data"]["marked"] is True
    assert target.read_bytes() == before.replace(b"status: draft\n", b"status: validated\n")


def test_mark_keeps_crlf_line_endings(tmp_path, synthlog_home):
    target = _setup(tmp_path, synthlog_home, edit=lambda d: d.update(status="draft"))
    crlf = target.read_bytes().replace(b"\n", b"\r\n")
    target.write_bytes(crlf)
    assert validate("--mark").exit_code == 0
    assert target.read_bytes() == crlf.replace(b"status: draft\r\n", b"status: validated\r\n")


def test_mark_does_not_touch_approved_or_failed(tmp_path, synthlog_home):
    target = _setup(tmp_path, synthlog_home)  # fixture is approved
    before = target.read_bytes()
    assert validate("--mark").exit_code == 0
    assert target.read_bytes() == before

    def broken(data):
        data["status"] = "draft"
        data["fields"][0]["fmt"] = "%d/%m/%Y"

    target2 = _setup(tmp_path / "b", synthlog_home, edit=broken)
    before2 = target2.read_bytes()
    assert validate("--mark").exit_code == 1
    assert target2.read_bytes() == before2


def test_path_argument_loads_file_directly(tmp_path, synthlog_home):
    target = _setup(tmp_path, synthlog_home)
    draft = tmp_path / "draft.yaml"
    shutil.copy(target, draft)
    target.unlink()  # not in the library any more
    result = runner.invoke(app, ["profile", "validate", str(draft), "--events", "5", "--json"])
    assert result.exit_code == 0, result.stdout
    assert json.loads(result.stdout)["data"]["events"] == 5
    assert runner.invoke(app, ["profile", "validate", str(tmp_path / "x.yaml")]).exit_code == 2


def test_json_failure_envelope_has_issues(tmp_path, synthlog_home):
    def edit(data):
        data["fields"].append({"name": "invented", "const": "x"})

    _setup(tmp_path, synthlog_home, edit=edit)
    doc = json.loads(validate("--json").stdout)
    assert doc["ok"] is False and doc["error"]["type"] == "ValidationFailed"
    assert "unknown_key invented" in doc["error"]["message"]
    assert doc["data"]["passed"] is False
    assert doc["data"]["issues"][0]["rendered_example"].startswith("invented=")


def test_own_sample_file_is_real():
    assert OWN_SAMPLE.read_text(encoding="utf-8").startswith("<185>date=")
