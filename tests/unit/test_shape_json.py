"""Shape check and scaffold for JSON bodies (synthetic alert-like lines)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from synthlog.errors import InputError, ValidationFailed
from synthlog.profiles import loader
from synthlog.profiles.scaffold import SampleText, build_draft
from synthlog.profiles.schema import Profile, check_references
from synthlog.validate.references import parse_line
from synthlog.validate.shape import check_shape

ELASTIC_PATH = "packages/acme/data_stream/alert/_dev/test/pipeline/test.log"
ELASTIC_REF = f"elastic-integrations@7500e656:{ELASTIC_PATH}"
PID = "acme.box.alert"


def _alert(**changes) -> dict:
    data = {
        "kind": "A",
        "id": "AL-0001",
        "score": 63,
        "created": "2026-03-01T10:00:00Z",
        "scope": {"count": 2, "items": [{"type": "host", "name": "h1", "ips": ["10.0.0.1"]}]},
        "tags": ["x"],
        "note": None,
    }
    data.update(changes)
    return data


LINES = [
    _alert(),
    _alert(
        id="AL-0002",
        score=70,
        scope={
            "count": 1,
            "items": [
                {"type": "account", "name": "a1", "ips": [], "extra": "e"},
                {"type": "host", "name": "h2", "ips": ["10.0.0.2", "10.0.0.3"]},
            ],
        },
    ),
    _alert(kind="B", id="AL-0003", created="2026-03-01T10:00:00+07:00"),  # other kind
]


def _text(lines: list[dict]) -> str:
    return "\n".join(json.dumps(x, separators=(",", ":")) for x in lines) + "\n"


def _profile_data() -> dict:
    host = {
        "object": {
            "type": "host",
            "name": {"from": "host.name"},
            "ips": [{"from": "host.ip"}],
        }
    }
    return {
        "id": PID,
        "vendor": "Acme",
        "product": "Box",
        "log_type": "alert",
        "provenance": {"samples": [ELASTIC_REF], "select": {"kind": "A"}},
        "format": {"envelope": {"type": "none"}, "body": {"type": "json"}},
        "fields": [
            {"name": "kind", "const": "A"},
            {"name": "id", "template": "AL-{_n}"},
            {"name": "_n", "internal": True, "gen": "counter", "args": {"width": 4}},
            {"name": "score", "type": "int", "gen": "int", "args": {"min": 60, "max": 80}},
            {"name": "created", "gen": "time.utc", "fmt": "%Y-%m-%dT%H:%M:%SZ"},
            {"name": "scope.count", "type": "int", "const": 1},
            {"name": "scope.items", "list": [host]},
            {"name": "tags", "const": None, "optional": True},
            {"name": "note", "const": None},
        ],
    }


def _setup(tmp_path, synthlog_home, *, edit=None, lines=None, select=None) -> tuple[Path, Path]:
    samples = tmp_path / "samples"
    sample_file = samples / "elastic-integrations" / "7500e656aaaaaaaa" / ELASTIC_PATH
    sample_file.parent.mkdir(parents=True)
    sample_file.write_text(_text(lines or LINES), encoding="utf-8")
    data = _profile_data()
    if select is not None:
        data["provenance"]["select"] = select
    if edit:
        edit(data)
    lib = tmp_path / "lib"
    target = lib / "acme" / "box" / "alert.yaml"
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


def _failure(tmp_path, synthlog_home, **kwargs) -> dict[tuple[str, str], dict]:
    with pytest.raises(ValidationFailed) as exc:
        _check(tmp_path, synthlog_home, **kwargs)
    return {(i["kind"], i["key"]): i for i in exc.value.data["issues"]}


def test_matching_profile_passes_and_select_picks_the_layout(tmp_path, synthlog_home):
    result = _check(tmp_path, synthlog_home)
    assert result.passed and not result.issues
    assert [(u.lines, u.selected) for u in result.samples] == [(3, 2)]  # kind A only


def test_array_structure_is_compared_per_element_path(tmp_path, synthlog_home):
    def bare(data):
        data["fields"][6] = {"name": "scope.items", "list": [{"object": {"type": "host"}}]}

    issues = _failure(tmp_path, synthlog_home, edit=bare)
    assert ("missing_key", "scope.items[].name") in issues
    assert ("missing_key", "scope.items[].ips[]") in issues
    assert ("missing_key", "scope.items[].type") not in issues


def test_unknown_nested_key_is_reported_with_its_path(tmp_path, synthlog_home):
    def extra(data):
        data["fields"].append({"name": "scope.surprise", "const": "x"})

    issues = _failure(tmp_path, synthlog_home, edit=extra)
    assert ("unknown_key", "scope.surprise") in issues


def test_a_number_written_as_a_string_is_a_shape_difference(tmp_path, synthlog_home):
    def as_string(data):
        data["fields"][3] = {"name": "score", "const": "63"}  # a number in the samples

    issues = _failure(tmp_path, synthlog_home, edit=as_string)
    assert issues[("value_shape", "score")]["message"].startswith("'score' rendered as int/quoted")


def test_a_string_written_as_a_number_is_a_shape_difference(tmp_path, synthlog_home):
    def as_number(data):
        data["fields"][0] = {"name": "kind", "type": "int", "const": 5}

    assert ("value_shape", "kind") in _failure(tmp_path, synthlog_home, edit=as_number)


def test_null_is_not_an_empty_string(tmp_path, synthlog_home):
    def blank(data):
        data["fields"][8] = {"name": "note", "const": ""}

    assert ("value_shape", "note") in _failure(tmp_path, synthlog_home, edit=blank)


def test_timestamp_must_be_utc(tmp_path, synthlog_home):
    def local(data):
        data["fields"][4] = {"name": "created", "const": "2026-03-01T10:00:00+07:00"}

    # the third sample line is the other kind, so select it: its shape accepts the offset
    issues = _failure(tmp_path, synthlog_home, edit=local, select={"kind": "A"})
    assert ("timestamp", "created") in issues
    assert issues[("timestamp", "created")]["count"] == 200


def test_missing_top_level_key_is_an_issue(tmp_path, synthlog_home):
    def drop(data):
        data["fields"] = [f for f in data["fields"] if f["name"] != "score"]

    assert ("missing_key", "score") in _failure(tmp_path, synthlog_home, edit=drop)


def test_optional_field_may_be_absent(tmp_path, synthlog_home):
    def optional(data):  # `tags` is optional in the profile: its absence is fine
        data["fields"] = [f for f in data["fields"] if f["name"] != "tags"]
        data["fields"].append({"name": "tags", "list": ["x"], "optional": True, "omit_prob": 1.0})

    assert _check(tmp_path, synthlog_home, edit=optional).passed


def test_select_on_other_value_finds_no_lines(tmp_path, synthlog_home):
    target, samples = _setup(tmp_path, synthlog_home, select={"kind": "Z"})
    with pytest.raises(ValidationFailed, match="no sample line matches select"):
        check_shape(loader.load_file(target), str(target), samples)


def test_a_sample_that_is_not_json_is_counted_not_fatal(tmp_path, synthlog_home):
    target, samples = _setup(tmp_path, synthlog_home)
    path = next(samples.rglob("test.log"))
    path.write_text(path.read_text(encoding="utf-8") + "not json\n[1,2]\n", encoding="utf-8")
    result = check_shape(loader.load_file(target), str(target), samples)
    assert result.passed and result.samples[0].unparsed == 2 and result.warnings


def test_json_body_is_parsed_without_an_envelope():
    parsed = parse_line('{"a":{"b":[1,"x"]}}', Profile.model_validate(_profile_data()).format.body)
    assert parsed.envelope == "none"
    assert [(p.key, p.value, p.quoted) for p in parsed.pairs] == [
        ("a.b[]", "1", False),
        ("a.b[]", "x", True),
    ]


# --- scaffold ----------------------------------------------------------------------------------


def _draft(lines: list[dict], **kwargs):
    return build_draft([SampleText(ELASTIC_REF, _text(lines))], PID, **kwargs)


def _fields(draft) -> dict[str, dict]:
    return {f["name"]: f for f in yaml.safe_load(draft.text)["fields"]}


def test_scaffold_writes_one_field_per_leaf_path_in_sample_order():
    draft = _draft(LINES[:2])
    fields = _fields(draft)
    assert list(fields) == [
        "kind",
        "id",
        "score",
        "created",
        "scope.count",
        "scope.items",
        "tags",
        "note",
    ]
    assert draft.fields == 8 and draft.envelope == "none"
    data = yaml.safe_load(draft.text)
    assert data["format"]["body"] == {"type": "json"}
    assert data["format"]["envelope"] == {"type": "none"}


def test_scaffold_types_come_from_json_types_not_from_text():
    fields = _fields(_draft([_alert(id="1", score=63, ratio=0.5, flag=True, ip="10.0.0.9")]))
    assert fields["id"]["type"] == "str"  # the string "1" stays a string
    assert fields["score"]["type"] == "int" and fields["score"]["const"] == 63
    assert fields["ratio"]["type"] == "float"
    assert fields["flag"] == {"name": "flag", "type": "bool", "const": True}
    assert fields["ip"]["type"] == "ip"
    assert fields["note"] == {"name": "note", "const": None}


def test_scaffold_makes_utc_timestamps_a_time_generator():
    fields = _fields(_draft([_alert(), _alert(created="2026-03-02T11:00:00Z")]))
    assert fields["created"]["gen"] == "time.utc" and fields["created"]["fmt"].endswith("Z")
    millis = _fields(_draft([_alert(created="2026-03-01T10:00:00.123Z")]))
    assert millis["created"]["gen"] == "time.iso"


def test_scaffold_summarises_an_array_as_one_merged_element():
    draft = _draft(LINES[:2])
    items = _fields(draft)["scope.items"]["list"]
    assert len(items) == 1
    members = items[0]["object"]
    assert list(members) == ["type", "name", "ips", "extra"]  # union of all elements, in order
    assert members["ips"] == {"list": [{"const": "10.0.0.1"}]}
    assert any("scope.items" in w and "array" in w for w in draft.warnings)


def test_scaffold_draft_loads_renders_and_passes_its_own_shape_check(tmp_path, synthlog_home):
    draft = _draft(LINES[:2])
    profile = Profile.model_validate(yaml.safe_load(draft.text))
    assert not check_references(profile)
    lib = tmp_path / "lib" / "acme" / "box" / "alert.yaml"
    lib.parent.mkdir(parents=True)
    lib.write_text(draft.text.replace("synthlog-scaffold", "x"), encoding="utf-8")
    samples = tmp_path / "samples" / "elastic-integrations" / "7500e656aaaaaaaa" / ELASTIC_PATH
    samples.parent.mkdir(parents=True)
    samples.write_text(_text(LINES[:2]), encoding="utf-8")
    result = check_shape(loader.load_file(lib), str(lib), tmp_path / "samples")
    assert result.passed


def test_scaffold_select_and_errors():
    draft = _draft(LINES, select={"kind": "B"})
    assert draft.samples[0].selected == 1
    with pytest.raises(InputError, match="no sample line matches"):
        _draft(LINES, select={"kind": "Z"})


def test_scaffold_still_reads_kv_lines():
    draft = build_draft([SampleText(ELASTIC_REF, "a=1 b=2\n")], PID)
    assert yaml.safe_load(draft.text)["format"]["body"]["type"] == "kv"
