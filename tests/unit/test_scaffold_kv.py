"""`profile scaffold`: KV samples to a draft profile."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import InputError
from synthlog.profiles import loader
from synthlog.profiles.scaffold import SampleText, build_draft
from synthlog.profiles.schema import Profile, check_references

ROOT = Path(__file__).parents[2]
BUNDLED = ROOT / "samples" / "fortinet_fortigate" / "log" / "utm-ips-log4shell.log"
BUNDLED_REF = "synthlog:samples/fortinet_fortigate/log/utm-ips-log4shell.log"
ELASTIC_PATH = "packages/x/data_stream/log/_dev/test/pipeline/test.log"
ELASTIC_REF = f"elastic-integrations@7500e656:{ELASTIC_PATH}"
PID = "acme.box.events"
runner = CliRunner()


def _draft(lines: list[str], **kwargs):
    ref = "synthlog:samples/acme/box/test.log"
    return build_draft([SampleText(ref, "\n".join(lines) + "\n")], PID, **kwargs)


def _fields(draft) -> dict[str, dict]:
    data = yaml.safe_load(draft.text)
    return {f["name"]: f for f in data["fields"]}


def test_field_order_is_merged_across_lines():
    draft = _draft(["a=1 b=2 d=4", "a=1 c=3 d=4", "a=1 e=5"])
    assert list(_fields(draft)) == ["a", "b", "c", "d", "e"]


def test_optional_only_for_keys_missing_somewhere():
    draft = _draft(["a=1 b=2", "a=1 c=3"])
    fields = _fields(draft)
    assert "optional" not in fields["a"]
    assert fields["b"]["optional"] is True and fields["c"]["optional"] is True
    assert draft.single_line_fields == ["b", "c"]


def test_single_line_report_is_empty_for_one_line():
    assert _draft(["a=1 b=2"]).single_line_fields == []


def test_value_heuristics():
    lines = [
        'date=2026-01-02 time=10:11:12 eventtime=1772359200000000000 logid="0419016384" '
        'kind="x" ip=10.0.0.1 count=5 name="alpha" ratio=1.5 srcip=10.0.0.9',
        'date=2026-01-03 time=10:11:13 eventtime=1772359201000000000 logid="0419016384" '
        'kind="x" ip=10.0.0.2 count=9 name="beta" ratio=2.5 srcip=10.0.0.9',
    ]
    f = _fields(_draft(lines))
    assert f["date"] == {
        "name": "date",
        "type": "str",
        "gen": "time.local",
        "fmt": "%Y-%m-%d",
        "quote": "never",
    }
    assert f["time"]["fmt"] == "%H:%M:%S" and f["time"]["gen"] == "time.local"
    assert f["eventtime"]["gen"] == "time.epoch_ns" and f["eventtime"]["type"] == "int"
    assert f["logid"]["const"] == "0419016384" and f["logid"]["type"] == "str"  # leading zero
    assert f["kind"]["const"] == "x"
    assert f["ip"]["gen"] == "ip" and f["ip"]["type"] == "ip"
    assert f["srcip"]["const"] == "10.0.0.9"
    assert f["count"]["gen"] == "int" and f["count"]["args"] == {"min": 5, "max": 9}
    assert f["name"]["enum"] == ["alpha", "beta"]
    assert f["ratio"]["type"] == "float"


def test_epoch_seconds_and_millis_by_digit_count():
    f = _fields(_draft(["eventtime=1772359200 ts_time=1772359200123", "eventtime=1772359201"]))
    assert f["eventtime"]["gen"] == "time.epoch_s"
    assert f["ts_time"]["gen"] == "time.epoch_ms"


def test_distinct_values_are_reported():
    draft = _draft(["id=1 k=a", "id=2 k=a", "id=3 k=b"])
    assert draft.distinct_fields == ["id"]


def test_enum_is_capped_at_twenty_with_a_warning():
    lines = [f'v="val{i}"' for i in range(25)]
    draft = _draft(lines)
    assert len(_fields(draft)["v"]["enum"]) == 20
    assert any("25 distinct" in w for w in draft.warnings)


def test_quote_override_only_when_it_differs_from_strings_mode():
    f = _fields(_draft(['a="x" b=y c="5" d=6', 'a="y" b=z c="7" d=8']))
    assert "quote" not in f["a"]  # quoted string: default
    assert f["b"]["quote"] == "never"  # bare string
    assert f["c"]["quote"] == "always" and f["c"]["type"] == "int"  # quoted int
    assert "quote" not in f["d"]


def test_envelope_from_most_common_pri():
    draft = _draft(["<185>a=1", "<189>a=2", "<189>a=3"])
    env = yaml.safe_load(draft.text)["format"]["envelope"]
    assert env == {"type": "pri", "facility": 23, "severity": 5}
    assert draft.envelope == "pri"


def test_no_pri_means_no_envelope():
    draft = _draft(["a=1"])
    assert yaml.safe_load(draft.text)["format"]["envelope"] == {"type": "none"}


def test_select_keeps_matching_lines_only():
    lines = ["type=a x=1 only_a=1", "type=b x=2 only_b=1"]
    draft = _draft(lines, select={"type": "b"})
    assert list(_fields(draft)) == ["type", "x", "only_b"]
    assert draft.samples[0].lines == 2 and draft.samples[0].selected == 1
    assert yaml.safe_load(draft.text)["provenance"]["select"] == {"type": "b"}


def test_select_matching_nothing_is_input_error():
    with pytest.raises(InputError, match="no sample line matches"):
        _draft(["type=a"], select={"type": "z"})


def test_unparsable_lines_are_counted_not_fatal():
    draft = _draft(["a=1", 'a="open', "a=2"])
    assert draft.samples[0].unparsed == 1 and draft.samples[0].selected == 2


def test_draft_passes_the_schema_and_is_a_draft():
    draft = _draft(['<185>date=2026-01-02 time=1:2:3 a="x y" b=1', "<185>date=2026-01-02 b=2"])
    profile = Profile.model_validate(yaml.safe_load(draft.text))
    assert not check_references(profile)
    assert profile.status == "draft"
    assert profile.provenance.authored_by.agent == "synthlog-scaffold"
    assert [e.name for e in profile.event_types] == ["default"]
    assert profile.format.body.quote_mode == "strings"


def test_awkward_values_survive_yaml():
    lines = ['a="say \\"hi\\" {x: [1]} #c" b="0123" c="yes" d="null"']
    draft = _draft(lines)
    profile = Profile.model_validate(yaml.safe_load(draft.text))
    consts = {f.name: f.const for f in profile.fields}
    assert consts == {"a": 'say "hi" {x: [1]} #c', "b": "0123", "c": "yes", "d": "null"}


def test_name_overrides_and_defaults():
    data = yaml.safe_load(_draft(["a=1"]).text)
    assert (data["vendor"], data["product"], data["log_type"]) == ("Acme", "Box", "events")
    data = yaml.safe_load(_draft(["a=1"], vendor="ACME", product="BoxOS", log_type="x/y").text)
    assert (data["vendor"], data["product"], data["log_type"]) == ("ACME", "BoxOS", "x/y")


def test_bad_id_is_input_error():
    with pytest.raises(InputError):
        build_draft([SampleText(BUNDLED_REF, "a=1")], "only.two")


# --- service and CLI -----------------------------------------------------------------------


def _home(synthlog_home: Path, tmp_path: Path) -> Path:
    """Config with a tmp library and a fake fetched Elastic sample."""
    lib = tmp_path / "lib"
    samples = tmp_path / "samples"
    sample = samples / "elastic-integrations" / "7500e656aaaaaaaa" / ELASTIC_PATH
    sample.parent.mkdir(parents=True)
    sample.write_text('type=a x=1\ntype="b" x=2 extra="e"\n', encoding="utf-8")
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(
        f"library: {lib.as_posix()}\nsamples: {samples.as_posix()}\n", encoding="utf-8"
    )
    return lib


def scaffold(*args: str):
    return runner.invoke(app, ["profile", "scaffold", *args])


def test_scaffold_ref_writes_draft_into_library_drafts(tmp_path, synthlog_home):
    lib = _home(synthlog_home, tmp_path)
    result = scaffold(ELASTIC_REF, "--id", PID, "--select", "type=b", "--json")
    assert result.exit_code == 0, result.stdout + result.stderr
    data = json.loads(result.stdout)["data"]
    target = lib / "_drafts" / f"{PID}.yaml"
    assert data["path"] == str(target) and data["scope"] == "library" and data["fields"] == 3
    assert [(s["lines"], s["selected"]) for s in data["samples"]] == [(2, 1)]
    profile = loader.load_file(target)
    assert profile.status == "draft"
    assert profile.provenance.samples == [ELASTIC_REF]
    assert profile.provenance.select == {"type": "b"}


def test_existing_draft_needs_force(tmp_path, synthlog_home):
    lib = _home(synthlog_home, tmp_path)
    assert scaffold(ELASTIC_REF, "--id", PID).exit_code == 0
    target = lib / "_drafts" / f"{PID}.yaml"
    target.write_text("# edited\n", encoding="utf-8")
    again = scaffold(ELASTIC_REF, "--id", PID)
    assert again.exit_code == 2 and "--force" in again.stderr
    assert target.read_text(encoding="utf-8") == "# edited\n"
    assert scaffold(ELASTIC_REF, "--id", PID, "--force").exit_code == 0
    assert target.read_text(encoding="utf-8").startswith("id: ")


def test_repo_sample_path_becomes_a_bundled_ref(tmp_path, synthlog_home):
    lib = _home(synthlog_home, tmp_path)
    result = scaffold(str(BUNDLED), "--id", "fortinet.fortigate.utm_ips")
    assert result.exit_code == 0, result.stdout + result.stderr
    profile = loader.load_file(lib / "_drafts" / "fortinet.fortigate.utm_ips.yaml")
    assert profile.provenance.samples == [BUNDLED_REF]
    assert profile.format.envelope.facility == 23 and profile.format.envelope.severity == 1


def test_path_outside_repo_samples_is_refused(tmp_path, synthlog_home):
    lib = _home(synthlog_home, tmp_path)
    stray = tmp_path / "private.log"
    stray.write_text("a=1\n", encoding="utf-8")
    result = scaffold(str(stray), "--id", PID)
    assert result.exit_code == 2 and "shareable" in result.stderr
    assert not (lib / "_drafts").exists()


def test_missing_file_and_bad_select_are_input_errors(tmp_path, synthlog_home):
    _home(synthlog_home, tmp_path)
    assert scaffold(str(tmp_path / "nope.log"), "--id", PID).exit_code == 2
    assert scaffold(ELASTIC_REF, "--id", PID, "--select", "novalue").exit_code == 2
    assert scaffold(ELASTIC_REF, "--id", PID, "--select", "type=zzz").exit_code == 2


def test_override_writes_to_the_workspace(tmp_path, synthlog_home):
    lib = _home(synthlog_home, tmp_path)
    ws = tmp_path / "ws"
    assert runner.invoke(app, ["workspace", "init", "ws1", "--path", str(ws)]).exit_code == 0
    result = runner.invoke(
        app, ["-w", "ws1", "profile", "scaffold", ELASTIC_REF, "--id", PID, "--override", "--json"]
    )
    assert result.exit_code == 0, result.stdout + result.stderr
    data = json.loads(result.stdout)["data"]
    assert data["scope"] == "workspace"
    assert Path(data["path"]) == ws / "profiles" / f"{PID}.yaml"
    assert not (lib / "_drafts").exists()


def test_text_report_lists_reads_and_problem_fields(tmp_path, synthlog_home):
    _home(synthlog_home, tmp_path)
    out = scaffold(ELASTIC_REF, "--id", PID).stdout
    assert "draft:" in out and "2 line(s), 2 selected" in out
    assert "seen in one line only: extra" in out
