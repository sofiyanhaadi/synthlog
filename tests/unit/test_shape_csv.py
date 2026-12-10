"""Shape check and scaffold for CSV bodies (synthetic PAN-OS-like lines)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import InputError, ValidationFailed
from synthlog.profiles import loader
from synthlog.profiles.scaffold import SampleText, build_draft
from synthlog.profiles.schema import CsvBody, Profile, check_references
from synthlog.validate.references import parse_line
from synthlog.validate.shape import check_shape, classify

COMMIT = "7500e656"
ELASTIC_PATH = "packages/acme/data_stream/log/_dev/test/pipeline/test.log"
ELASTIC_REF = f"elastic-integrations@{COMMIT}:{ELASTIC_PATH}"
PID = "acme.box.events"
runner = CliRunner()

# Seven columns: future_use, time, type, subtype, srcip, count, note
LINES = [
    '<14>Mar  1 10:00:00 fw1 1,2026/03/01 10:00:00,THREAT,vulnerability,203.0.113.9,0,"a,b"',
    "<14>Mar  1 10:00:01 fw1 1,2026/03/01 10:00:01,THREAT,vulnerability,203.0.113.10,5,x y",
    "<14>Mar  1 10:00:02 fw1 1,2026/03/01 10:00:02,TRAFFIC,end,203.0.113.11,7,other",
    "<14>Mar  1 10:00:03 fw1 1,2026/03/01 10:00:03,THREAT,vulnerability,203.0.113.12,6,"
    "7,extra-column",  # a different column count
]


def _profile_data() -> dict:
    return {
        "id": PID,
        "vendor": "Acme",
        "product": "Box",
        "log_type": "events",
        "provenance": {"samples": [ELASTIC_REF], "select": {"type": "THREAT"}},
        "format": {"envelope": {"type": "rfc3164"}, "body": {"type": "csv"}},
        "fields": [
            {"name": "future_use", "type": "int", "const": 1},
            {"name": "time", "gen": "time.local", "fmt": "%Y/%m/%d %H:%M:%S"},
            {"name": "type", "const": "THREAT"},
            {"name": "subtype", "const": "vulnerability"},
            {"name": "srcip", "type": "ip", "from": "activity.src.ip"},
            {"name": "count", "type": "int", "gen": "int", "args": {"min": 0, "max": 9}},
            {"name": "note", "enum": ["a,b", "x y"]},
        ],
        "event_types": [{"name": "default"}],
    }


def _setup(tmp_path, synthlog_home, *, edit=None, lines=None, select=None) -> tuple[Path, Path]:
    samples = tmp_path / "samples"
    sample_file = samples / "elastic-integrations" / "7500e656aaaaaaaa" / ELASTIC_PATH
    sample_file.parent.mkdir(parents=True)
    sample_file.write_text("\n".join(lines or LINES) + "\n", encoding="utf-8")
    data = _profile_data()
    if select is not None:
        data["provenance"]["select"] = select
    if edit:
        edit(data)
    lib = tmp_path / "lib"
    target = lib / "acme" / "box" / "events.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(
        f"library: {lib.as_posix()}\nsamples: {samples.as_posix()}\n", encoding="utf-8"
    )
    return target, samples


def _check(tmp_path, synthlog_home, **kwargs):
    target, samples = _setup(tmp_path, synthlog_home, **kwargs)
    return check_shape(loader.load_file(target), str(target), samples)


def _failure(tmp_path, synthlog_home, **kwargs):
    with pytest.raises(ValidationFailed) as exc:
        _check(tmp_path, synthlog_home, **kwargs)
    return exc.value.data


def test_csv_profile_passes_against_matching_lines(tmp_path, synthlog_home):
    result = _check(tmp_path, synthlog_home)
    assert result.passed and not result.issues
    assert [(u.lines, u.selected) for u in result.samples] == [(4, 3)]  # THREAT lines only


def test_internal_fields_do_not_take_a_column(tmp_path, synthlog_home):
    # An internal field is not rendered, so it must not shift the column names: with it first,
    # `select: type=THREAT` would otherwise be read from the subtype column and match nothing.
    def add_internal_first(data):
        data["fields"].insert(0, {"name": "hidden", "internal": True, "const": "x"})

    result = _check(tmp_path, synthlog_home, edit=add_internal_first)
    assert result.passed and not result.issues
    assert [u.selected for u in result.samples] == [3]


def test_column_count_mismatch_is_an_issue(tmp_path, synthlog_home):
    def drop_column(data):
        data["fields"].pop()  # 6 columns instead of 7

    data = _failure(tmp_path, synthlog_home, edit=drop_column)
    issues = {(i["kind"], i["key"]): i for i in data["issues"]}
    assert ("column_count", "columns") in issues
    assert "6 columns" in issues[("column_count", "columns")]["message"]
    assert issues[("column_count", "columns")]["count"] == 200


def test_samples_with_other_column_counts_are_ignored_for_shapes(tmp_path, synthlog_home):
    # The 8-column THREAT line has srcip as a non-ip in column 5; it must not widen the model.
    lines = [*LINES[:3], "<14>Mar  1 10:00:03 fw1 1,2026/03/01 10:00:03,THREAT,v,bad,6,7,8"]
    assert _check(tmp_path, synthlog_home, lines=lines).passed


def test_value_shape_is_checked_per_column(tmp_path, synthlog_home):
    def wrong(data):
        data["fields"][5] = {"name": "count", "const": "text"}  # sample has numbers

    data = _failure(tmp_path, synthlog_home, edit=wrong)
    assert {(i["kind"], i["key"]) for i in data["issues"]} == {("value_shape", "count")}


def test_empty_versus_filled_column_is_a_shape_difference(tmp_path, synthlog_home):
    def empty(data):
        data["fields"][4] = {"name": "srcip", "const": ""}

    data = _failure(tmp_path, synthlog_home, edit=empty)
    assert {(i["kind"], i["key"]) for i in data["issues"]} == {("value_shape", "srcip")}


def test_quoting_is_part_of_the_shape(tmp_path, synthlog_home):
    def always(data):
        data["fields"][4]["quote"] = "always"  # the samples never quote an address

    data = _failure(tmp_path, synthlog_home, edit=always)
    assert ("value_shape", "srcip") in {(i["kind"], i["key"]) for i in data["issues"]}


def test_envelope_is_checked(tmp_path, synthlog_home):
    def none(data):
        data["format"]["envelope"] = {"type": "none"}

    data = _failure(tmp_path, synthlog_home, edit=none)
    assert ("envelope", "envelope") in {(i["kind"], i["key"]) for i in data["issues"]}


def test_select_uses_field_names(tmp_path, synthlog_home):
    result = _check(tmp_path, synthlog_home, select={"type": "TRAFFIC"}, edit=_as_traffic)
    assert [u.selected for u in result.samples] == [1]


def _as_traffic(data):
    data["fields"][2] = {"name": "type", "const": "TRAFFIC"}
    data["fields"][3] = {"name": "subtype", "const": "end"}
    data["fields"][6] = {"name": "note", "const": "other"}


def test_select_matching_nothing_fails_with_a_hint(tmp_path, synthlog_home):
    with pytest.raises(ValidationFailed, match="no sample line matches select"):
        _check(tmp_path, synthlog_home, select={"type": "NOPE"})


def test_cli_reports_a_column_count_issue(tmp_path, synthlog_home):
    def drop_column(data):
        data["fields"].pop()

    _setup(tmp_path, synthlog_home, edit=drop_column)
    result = runner.invoke(app, ["profile", "validate", PID, "--json"])
    assert result.exit_code == 1
    kinds = {i["kind"] for i in json.loads(result.stdout)["data"]["issues"]}
    assert kinds == {"column_count"}


def test_classify_knows_the_panos_timestamp():
    assert classify("2026/11/30 14:05:12") == "datetime_slash"
    assert classify("2026-11-30T14:05:12.481+07:00") == "datetime_iso"
    assert classify("0x8000000000000000") == "hex"
    assert classify("") == "empty"


def test_parse_line_names_cells_after_the_profile_fields():
    parsed = parse_line("<14>Mar  1 10:00:00 fw1 a,b,c", CsvBody(type="csv"), ["x", "y"])
    assert parsed.envelope == "rfc3164" and parsed.columns == 3
    assert [(p.key, p.value) for p in parsed.pairs] == [("x", "a"), ("y", "b"), ("col03", "c")]


# --- scaffold ---------------------------------------------------------------------------------

PANOS = [
    "<14>Dec  4 07:00:00 fw1 1,2026/12/04 07:00:00,0132A,THREAT,vulnerability,2562,"
    '2026/12/04 07:00:00,198.51.100.1,10.0.0.1,"/a,b",0x1102000,"tag1,tag2",',
    "<14>Dec  4 07:00:01 fw1 1,2026/12/04 07:00:01,0132A,THREAT,vulnerability,2562,"
    '2026/12/04 07:00:01,198.51.100.2,10.0.0.1,/c,0x1102000," spaced ",',
    "<14>Dec  4 07:00:02 fw1 1,2026/12/04 07:00:02,0132A,TRAFFIC,end,2562,"
    "2026/12/04 07:00:02,198.51.100.3,10.0.0.1,x,0x0,t,",
    "<14>Dec  4 07:00:03 fw1 1,2026/12/04 07:00:03,0132A,THREAT,vulnerability,2562,"
    "2026/12/04 07:00:03,198.51.100.4,10.0.0.1,/d,0x1102000,t,extra,column",
]


def _csv_draft(lines=PANOS, **kwargs):
    ref = "synthlog:samples/acme/box/test.log"
    return build_draft([SampleText(ref, "\n".join(lines) + "\n")], PID, **kwargs)


def test_scaffold_detects_csv_and_names_the_panos_header():
    draft = _csv_draft(select={"type": "THREAT"}, version_ref="PAN-OS 11.0")
    data = yaml.safe_load(draft.text)
    assert data["format"]["body"] == {"type": "csv"}
    assert data["format"]["envelope"] == {"type": "rfc3164", "facility": 1, "severity": 6}
    assert data["version_ref"] == "PAN-OS 11.0"
    names = [f["name"] for f in data["fields"]]
    assert names[:7] == [
        "future_use",
        "receive_time",
        "serial",
        "type",
        "subtype",
        "config_version",
        "generated_time",
    ]
    assert names[7:] == [f"col{i:02d}" for i in range(8, 14)]
    assert draft.fields == 13 and draft.envelope == "rfc3164"
    assert draft.text.startswith("# 13 columns, version_ref PAN-OS 11.0")
    assert (draft.samples[0].lines, draft.samples[0].selected) == (4, 3)
    assert any("2 different column counts" in w or "column counts" in w for w in draft.warnings)


def test_scaffold_csv_field_sources():
    fields = {
        f["name"]: f for f in yaml.safe_load(_csv_draft(select={"type": "THREAT"}).text)["fields"]
    }
    assert fields["receive_time"]["gen"] == "time.local"
    assert fields["receive_time"]["fmt"] == "%Y/%m/%d %H:%M:%S"
    assert fields["type"]["const"] == "THREAT" and fields["subtype"]["const"] == "vulnerability"
    assert fields["config_version"] == {"name": "config_version", "type": "int", "const": 2562}
    assert fields["col08"]["type"] == "ip" and fields["col09"]["const"] == "10.0.0.1"
    assert fields["col13"]["const"] == ""


def test_scaffold_csv_draft_loads_and_selects_by_column_number():
    draft = _csv_draft(select={"col04": "TRAFFIC"})
    profile = Profile.model_validate(yaml.safe_load(draft.text))
    assert not check_references(profile)
    assert profile.status == "draft" and profile.format.body.type == "csv"
    assert draft.samples[0].selected == 1


def test_scaffold_csv_select_matching_nothing_is_an_input_error():
    with pytest.raises(InputError, match="no sample line matches"):
        _csv_draft(select={"type": "NOPE"})


def test_scaffold_still_reads_kv_lines():
    draft = build_draft([SampleText("synthlog:samples/a/b.log", "a=1 b=2,3,4,5,6,7\n")], PID)
    assert yaml.safe_load(draft.text)["format"]["body"]["type"] == "kv"


def test_scaffold_cli_writes_a_csv_draft(tmp_path, synthlog_home):
    _setup(tmp_path, synthlog_home)
    result = runner.invoke(
        app,
        ["profile", "scaffold", ELASTIC_REF, "--id", "acme.box.drafted"]
        + ["--select", "col03=THREAT", "--version-ref", "Box 1.0", "--json"],
    )
    assert result.exit_code == 0, result.stdout + result.stderr
    data = json.loads(result.stdout)["data"]
    assert data["fields"] == 7 and data["envelope"] == "rfc3164"
    profile = loader.load_file(Path(data["path"]))
    assert profile.version_ref == "Box 1.0" and profile.format.body.type == "csv"


def test_csv_quoting_forced_by_the_value_is_not_a_shape_change():
    from synthlog.validate.shape import _csv_must_quote

    assert _csv_must_quote("a,b") and _csv_must_quote('say "hi"') and _csv_must_quote(" x")
    assert not _csv_must_quote("plain value") and not _csv_must_quote("")
