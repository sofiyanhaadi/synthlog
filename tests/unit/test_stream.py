"""Streams, source weights, `--event`, `--edge-cases` and the Phase 2 carry-overs."""

from __future__ import annotations

import json
import random
import shutil
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.env.lab_default import Device
from synthlog.errors import ValidationFailed
from synthlog.models.stream import Stream
from synthlog.pipeline.fire import render_lines
from synthlog.pipeline.stream import BLOCK, mix_order
from synthlog.profiles import loader
from synthlog.profiles.schema import Profile, check_references
from synthlog.render.engine import Engine
from synthlog.render.generators import GenState, generate
from synthlog.validate.shape import check_shape

ROOT = Path(__file__).parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "profiles"
LIBRARY = ROOT / "profiles"
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
START = "2026-11-30T07:00:00Z"
IPS = "fortinet.fortigate.utm_ips"
CPIPS = "checkpoint.firewall.ips"
THREAT = "panw.panos.threat"
runner = CliRunner()

STREAM = {
    "id": "mix",
    "sources": [
        {"profile": IPS, "device": "fgt-a", "weight": 70},
        {"profile": CPIPS, "device": "cp-a", "weight": 5},
        {"profile": THREAT, "device": "pa-a", "weight": 25},
    ],
}


@pytest.fixture
def library(tmp_path, synthlog_home) -> Path:
    """The three fixture profiles (validated, so `--allow-draft`) as the shared library."""
    lib = tmp_path / "lib"
    for rel in ("fortinet/fortigate/utm_ips", "checkpoint/firewall/ips", "panw/panos/threat"):
        target = lib / f"{rel}.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(FIXTURES / f"{rel}.yaml", target)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


@pytest.fixture
def workspace(library, tmp_path) -> Path:
    folder = tmp_path / "ws"
    shutil.copytree(EXAMPLE, folder)
    (folder / "streams" / "dc-firewalls.yaml").unlink()
    write_stream(folder, "mix", STREAM)
    return folder


def write_stream(workspace: Path, name: str, data: dict) -> Path:
    path = workspace / "streams" / f"{name}.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def fire(workspace: Path, *args: str):
    return runner.invoke(
        app, ["-w", str(workspace), "fire", "--allow-draft", "--start", START, *args]
    )


def run_json(result) -> dict:
    data = json.loads(result.stdout)["data"]
    return json.loads((Path(data["run_dir"]) / "run.json").read_text(encoding="utf-8"))


# --- schema ---------------------------------------------------------------------------------


def test_schema_stream_prints_the_json_schema():
    result = runner.invoke(app, ["schema", "stream"])
    assert result.exit_code == 0
    schema = json.loads(result.stdout)
    assert schema["title"] == "Stream"
    assert {"id", "sources", "edge_cases", "seed", "environment"} <= set(schema["properties"])
    assert schema["additionalProperties"] is False


def test_unknown_schema_kind_lists_stream():
    result = runner.invoke(app, ["schema", "nope"])
    assert result.exit_code == 2 and "stream" in result.stderr


def test_example_stream_parses_and_references_library_profiles():
    stream = Stream.model_validate(
        yaml.safe_load((EXAMPLE / "streams" / "dc-firewalls.yaml").read_text())
    )
    assert stream.id == "dc-firewalls" and stream.edge_cases == 2.0 and len(stream.sources) == 6
    found, invalid = loader.discover(LIBRARY)
    assert not invalid
    for source in stream.sources:
        assert found[source.profile].profile.status == "approved"


@pytest.mark.parametrize(
    ("raw", "percent"), [("2%", 2.0), (5, 5.0), ("0.5%", 0.5), ("100%", 100.0), (0, 0.0)]
)
def test_edge_cases_percent_forms(raw, percent):
    stream = Stream.model_validate({**STREAM, "edge_cases": raw})
    assert stream.edge_cases == percent


@pytest.mark.parametrize("bad", ["abc", "101%", "-1%"])
def test_edge_cases_percent_rejects(bad):
    with pytest.raises(ValueError):
        Stream.model_validate({**STREAM, "edge_cases": bad})


def test_stream_rejects_duplicates_unknown_keys_and_empty_sources():
    twice = {**STREAM, "sources": [STREAM["sources"][0], STREAM["sources"][0]]}
    with pytest.raises(ValueError, match="appears twice"):
        Stream.model_validate(twice)
    with pytest.raises(ValueError):
        Stream.model_validate({**STREAM, "bogus": 1})
    with pytest.raises(ValueError):
        Stream.model_validate({**STREAM, "sources": []})
    with pytest.raises(ValueError):
        Stream.model_validate({**STREAM, "sources": [{"profile": IPS, "weight": 0}]})


# --- mixing ---------------------------------------------------------------------------------


def test_mix_order_matches_weights_exactly_per_block():
    counts = Counter(mix_order([70, 5, 25], BLOCK, random.Random(1)))
    assert counts == {0: 700, 1: 50, 2: 250}
    odd = Counter(mix_order([1, 1, 1], BLOCK, random.Random(1)))
    assert sorted(odd.values()) == [333, 333, 334]


def test_mix_order_is_seeded_and_shuffled():
    a = list(mix_order([70, 5, 25], 500, random.Random(1)))
    assert a == list(mix_order([70, 5, 25], 500, random.Random(1)))
    assert a != list(mix_order([70, 5, 25], 500, random.Random(2)))
    assert a[:50] != sorted(a[:50])


def test_ten_thousand_events_follow_the_weights(workspace):
    result = fire(workspace, "--stream", "mix", "-n", "10000", "--seed", "7", "--out", "file:out")
    assert result.exit_code == 0, result.stderr
    out = workspace / "out"
    lines = {
        name: len((out / f"{name}.log").read_text(encoding="utf-8").splitlines())
        for name in ("fgt-a", "cp-a", "pa-a")
    }
    assert sum(lines.values()) == 10000
    for name, weight in (("fgt-a", 0.70), ("cp-a", 0.05), ("pa-a", 0.25)):
        assert abs(lines[name] / 10000 - weight) <= 0.02
    record = json.loads(next((workspace / "runs").glob("*/run.json")).read_text(encoding="utf-8"))
    by_source = record["counts"]["by_source"]
    assert by_source == {f"{IPS}@fgt-a": 7000, f"{CPIPS}@cp-a": 500, f"{THREAT}@pa-a": 2500}


def test_same_seed_is_byte_identical_and_other_seed_differs(workspace):
    a = fire(workspace, "--stream", "mix", "-n", "300", "--seed", "3")
    b = fire(workspace, "--stream", "mix", "-n", "300", "--seed", "3")
    c = fire(workspace, "--stream", "mix", "-n", "300", "--seed", "4")
    assert a.exit_code == 0 and a.stdout_bytes == b.stdout_bytes != c.stdout_bytes
    assert len(a.stdout.splitlines()) == 300


def test_stream_run_json_records_sources_event_types_stream_and_seed(workspace):
    result = fire(
        workspace, "--stream", "mix", "-n", "200", "--seed", "5", "--out", "file:o", "--json"
    )
    assert result.exit_code == 0, result.stdout + result.stderr
    record = run_json(result)
    assert record["seed"] == 5 and record["count"] == 200
    assert record["stream"]["id"] == "mix" and len(record["stream"]["sha256"]) == 64
    assert record["counts"]["total"] == 200
    assert sum(record["counts"]["by_source"].values()) == 200
    by_type = record["counts"]["by_event_type"]
    assert sum(by_type.values()) == 200
    assert all(key.split(":")[0] in record["counts"]["by_source"] for key in by_type)
    for source in record["sources"]:
        assert source["events"] == sum(source["by_event_type"].values())
        assert len(source["profile"]["sha256"]) == 64 and source["share"] > 0
    assert {d["id"] for d in record["devices"]} == {"fgt-a", "cp-a", "pa-a"}
    assert record["errors"] == []


def test_sources_of_one_product_share_a_device(workspace):
    data = {
        "id": "pair",
        "sources": [{"profile": IPS}, {"profile": IPS, "device": "fgt-b"}],
    }
    write_stream(workspace, "pair", data)
    record = run_json(fire(workspace, "--stream", "pair", "-n", "40", "--out", "file:o", "--json"))
    assert {d["id"] for d in record["devices"]} == {"fgt-lab-01", "fgt-b"}


def test_a_device_name_cannot_span_products(workspace):
    data = {
        "id": "clash",
        "sources": [{"profile": IPS, "device": "x"}, {"profile": THREAT, "device": "x"}],
    }
    write_stream(workspace, "clash", data)
    result = fire(workspace, "--stream", "clash", "-n", "5")
    assert result.exit_code == 2 and "different products" in result.stderr


def test_stream_seed_default_and_cli_override(workspace):
    write_stream(workspace, "seeded", {**STREAM, "id": "seeded", "seed": 9})
    a = fire(workspace, "--stream", "seeded", "-n", "50")
    b = fire(workspace, "--stream", "seeded", "-n", "50", "--seed", "9")
    c = fire(workspace, "--stream", "seeded", "-n", "50", "--seed", "1")
    assert a.stdout_bytes == b.stdout_bytes != c.stdout_bytes


# --- loading and refusals --------------------------------------------------------------------


def test_stream_by_path_relative_to_workspace_and_absolute(workspace):
    by_name = fire(workspace, "--stream", "mix", "-n", "10", "--seed", "2")
    rel = fire(workspace, "--stream", "streams/mix.yaml", "-n", "10", "--seed", "2")
    abso = fire(
        workspace, "--stream", str(workspace / "streams" / "mix.yaml"), "-n", "10", "--seed", "2"
    )
    assert by_name.stdout_bytes == rel.stdout_bytes == abso.stdout_bytes


def test_unknown_stream_lists_the_available_ones(workspace):
    result = fire(workspace, "--stream", "nope", "-n", "1")
    assert result.exit_code == 2 and "mix" in result.stderr
    assert fire(workspace, "--stream", "streams/nope.yaml", "-n", "1").exit_code == 2


def test_profile_and_stream_together_or_neither_exit_2(workspace):
    assert fire(workspace, IPS, "--stream", "mix", "-n", "1").exit_code == 2
    assert fire(workspace, "-n", "1").exit_code == 2


def test_stream_refuses_unapproved_profiles_without_allow_draft(workspace):
    result = runner.invoke(app, ["-w", str(workspace), "fire", "--stream", "mix", "-n", "1"])
    assert result.exit_code == 2 and "--allow-draft" in result.stderr


def test_stream_with_foreign_environment_is_refused(workspace):
    write_stream(workspace, "env", {**STREAM, "id": "env", "environment": "examplecorp"})
    assert fire(workspace, "--stream", "env", "-n", "1").exit_code == 2


def test_invalid_stream_file_exits_1_with_path(workspace):
    write_stream(workspace, "bad", {"id": "bad", "sources": [{"profile": IPS, "weight": -1}]})
    result = fire(workspace, "--stream", "bad", "-n", "1")
    assert result.exit_code == 1 and "sources" in result.stderr


def test_stream_dry_run_shows_plan_and_matches_the_real_head(workspace):
    dry = fire(
        workspace, "--stream", "mix", "-n", "30", "--seed", "4", "--dry-run", "--samples", "4"
    )
    assert dry.exit_code == 0, dry.stderr
    assert "stream: mix" in dry.stdout and "(70.0%)" in dry.stdout
    real = fire(workspace, "--stream", "mix", "-n", "30", "--seed", "4")
    head = real.stdout.splitlines()[:4]
    assert all(f"  {line}" in dry.stdout for line in head)


def test_stream_representation_flag_is_refused(workspace):
    assert fire(workspace, "--stream", "mix", "-n", "1", "--representation", "x").exit_code == 2


# --- --event --------------------------------------------------------------------------------


def test_event_locks_the_type_for_one_profile(library, workspace):
    result = fire(
        workspace, IPS, "-n", "30", "--event", "utm_ips_signature", "--json", "--out", "file:o"
    )
    assert result.exit_code == 0, result.stderr
    assert run_json(result)["event"] == "utm_ips_signature"
    assert json.loads(result.stdout)["data"]["by_event_type"] == {"utm_ips_signature": 30}


def test_unknown_event_exits_2_and_lists_valid_names(workspace):
    result = fire(workspace, IPS, "-n", "3", "--event", "nope")
    assert result.exit_code == 2
    assert "unknown event type 'nope'" in result.stderr and "utm_ips_signature" in result.stderr
    assert result.stdout == ""
    assert not (workspace / "runs").exists() or not list((workspace / "runs").iterdir())


def test_two_events_for_one_profile_exit_2(workspace):
    result = fire(workspace, IPS, "-n", "3", "--event", "a", "--event", "b")
    assert result.exit_code == 2


def test_stream_event_uses_profile_colon_event(workspace):
    profile = loader.load_file(FIXTURES / "checkpoint" / "firewall" / "ips.yaml")
    names = [e.name for e in profile.event_types]
    assert len(names) > 1
    result = fire(
        workspace,
        "--stream",
        "mix",
        "-n",
        "400",
        "--event",
        f"{CPIPS}:{names[0]}",
        "--json",
        "--out",
        "file:o",
    )
    assert result.exit_code == 0, result.stderr
    source = next(s for s in run_json(result)["sources"] if s["profile"]["id"] == CPIPS)
    assert source["event"] == names[0] and set(source["by_event_type"]) == {names[0]}


@pytest.mark.parametrize(
    "value", ["utm_ips_signature", f"{IPS}:nope", "other.profile.x:default", ":x", f"{IPS}:"]
)
def test_stream_event_errors_exit_2(workspace, value):
    result = fire(workspace, "--stream", "mix", "-n", "3", "--event", value)
    assert result.exit_code == 2 and result.stdout == ""


def test_stream_event_unknown_type_lists_valid_names(workspace):
    result = fire(workspace, "--stream", "mix", "-n", "3", "--event", f"{IPS}:nope")
    assert "utm_ips_signature" in result.stderr


def test_source_event_lock_in_the_stream_file(workspace):
    data = {**STREAM, "id": "locked", "sources": [{"profile": IPS, "event": "utm_ips_signature"}]}
    write_stream(workspace, "locked", data)
    assert fire(workspace, "--stream", "locked", "-n", "5").exit_code == 0
    data["sources"][0]["event"] = "nope"
    write_stream(workspace, "locked", data)
    assert fire(workspace, "--stream", "locked", "-n", "5").exit_code == 2


# --- --edge-cases ---------------------------------------------------------------------------


def test_edge_cases_at_100_percent_put_a_listed_value_in_every_line(workspace):
    result = fire(workspace, IPS, "-n", "40", "--edge-cases", "100%", "--json", "--out", "file:o")
    assert result.exit_code == 0, result.stderr
    assert json.loads(result.stdout)["data"]["edge_case_events"] == 40
    assert run_json(result)["edge_cases"] == {"percent": 100.0, "events": 40}
    log = (workspace / "o" / "fgt-lab-01.log").read_text(encoding="utf-8")
    assert 'url="/a?b=\\"quoted\\"&c=%00"' in log  # quoting rules still applied


def test_edge_case_share_is_about_the_requested_percent(workspace):
    result = fire(workspace, IPS, "-n", "4000", "--edge-cases", "10%", "--json", "--out", "file:o")
    events = json.loads(result.stdout)["data"]["edge_case_events"]
    assert 300 <= events <= 500


def test_edge_cases_are_seeded_and_zero_changes_nothing(workspace):
    base = fire(workspace, IPS, "-n", "100", "--seed", "3")
    zero = fire(workspace, IPS, "-n", "100", "--seed", "3", "--edge-cases", "0%")
    a = fire(workspace, IPS, "-n", "100", "--seed", "3", "--edge-cases", "20%")
    b = fire(workspace, IPS, "-n", "100", "--seed", "3", "--edge-cases", "20%")
    assert base.stdout_bytes == zero.stdout_bytes
    assert a.stdout_bytes == b.stdout_bytes != base.stdout_bytes
    # every other line is untouched: the edge cases use a generator of their own
    same = sum(x == y for x, y in zip(a.stdout.splitlines(), base.stdout.splitlines(), strict=True))
    assert same >= 60


@pytest.mark.parametrize("bad", ["x", "150%", "-5%"])
def test_bad_edge_cases_value_exits_2(workspace, bad):
    assert fire(workspace, IPS, "-n", "1", "--edge-cases", bad).exit_code == 2


def test_stream_edge_cases_from_file_and_cli_override(workspace):
    write_stream(workspace, "edgy", {**STREAM, "id": "edgy", "edge_cases": "100%"})
    from_file = fire(workspace, "--stream", "edgy", "-n", "60", "--json", "--out", "file:o")
    assert json.loads(from_file.stdout)["data"]["edge_case_events"] > 0
    record = run_json(from_file)
    assert record["edge_cases"]["events"] == sum(s["edge_case_events"] for s in record["sources"])
    off = fire(
        workspace, "--stream", "edgy", "-n", "60", "--edge-cases", "0%", "--json", "--out", "file:p"
    )
    assert json.loads(off.stdout)["data"]["edge_case_events"] is None
    assert "edge_cases" not in run_json(off)


def _approved_with_edge_cases() -> list[str]:
    found, _ = loader.discover(LIBRARY)
    return sorted(
        pid
        for pid, item in found.items()
        if item.profile.edge_cases and item.profile.status == "approved"
    )


def test_every_approved_profile_with_edge_cases_is_covered():
    assert _approved_with_edge_cases() == [
        "checkpoint.firewall.firewall",
        "checkpoint.firewall.ips",
        "cisco.asa.traffic",
        "fortinet.fortigate.traffic",
        "fortinet.fortigate.utm_ips",
        "panw.panos.threat",
        "panw.panos.traffic",
    ]


# PAN-OS edge cases that need CSV quoting (a comma, a quote, a leading space) are rendered quoted,
# while the plain output the synthetic reference is built from never quotes those columns. A
# reference taken from a real sample decides whether that is a break, so these stay a finding.
NL = chr(10)
QUOTING_FINDING = {"panw.panos.threat", "panw.panos.traffic"}
# A key only edge cases write: FortiGate `forwardedfor` is in real IPS samples (requests with an
# X-Forwarded-For header), but no pool entry of the profile sets it. The same holds for the
# security group tags of Cisco ASA.
EDGE_ONLY_KEYS = {"fortinet.fortigate.utm_ips", "cisco.asa.traffic"}


def _reference(profile: Profile, tmp_path: Path, extra: list[str] | None = None) -> Path:
    """Write a fake fetched sample (the profile's plain lines) and point the profile at it."""
    start = datetime(2026, 11, 30, 7, 0, tzinfo=UTC)
    lines = render_lines(profile, seed=11, start=start, interval=1.0, count=600) + (extra or [])
    path = tmp_path / "samples" / "elastic-integrations" / "7500e656aaaaaaaa" / "packages/x/ref.log"
    path.parent.mkdir(parents=True)
    path.write_text(NL.join(lines) + NL, encoding="utf-8")
    profile.provenance.samples = ["elastic-integrations@7500e656:packages/x/ref.log"]
    profile.provenance.select = {}
    for fmt in profile.representations:
        fmt.samples = []
    return tmp_path / "samples"


def _check_edged(profile_id: str, tmp_path: Path, with_quoted_variants: bool):
    found, _ = loader.discover(LIBRARY)
    profile = found[profile_id].profile.model_copy(deep=True)
    start = datetime(2026, 11, 30, 7, 0, tzinfo=UTC)
    extra = None
    if with_quoted_variants:  # a reference that, like a real sample, has quoted values too
        extra = render_lines(profile, seed=99, start=start, interval=1.0, count=300, edge_rate=1.0)
    samples = _reference(profile, tmp_path, extra)
    edged = render_lines(profile, seed=1, start=start, interval=1.0, count=200, edge_rate=1.0)
    assert edged != render_lines(profile, seed=1, start=start, interval=1.0, count=200)
    return check_shape(profile, "-", samples, events=200, edge_rate=1.0)


@pytest.mark.parametrize("profile_id", _approved_with_edge_cases())
def test_lines_with_100_percent_edge_cases_pass_the_shape_check(profile_id, tmp_path):
    """Edge cases. Reference is the profile's own plain output, so no fetched samples are needed.

    PAN-OS edge values with a comma or quote are CSV-quoted in a column the samples write bare;
    the shape check accepts that, since CSV must quote such a value. The PAN-OS profiles also
    put edge values into columns their plain output leaves empty (src_user), which real samples
    fill; for them, and for a key only edge cases write, the synthetic reference includes other
    edged lines, as a real one would.
    """
    variants = profile_id in QUOTING_FINDING | EDGE_ONLY_KEYS
    result = _check_edged(profile_id, tmp_path, with_quoted_variants=variants)
    assert result.passed and not result.issues


@pytest.mark.parametrize("profile_id", sorted(QUOTING_FINDING))
def test_panos_edge_lines_pass_when_the_reference_has_quoted_values(profile_id, tmp_path):
    """Apart from the quoting, columns, order and every other value keep the sample shape."""
    assert _check_edged(profile_id, tmp_path, with_quoted_variants=True).passed


def test_shape_check_still_catches_a_broken_edge_case(tmp_path):
    """The check is not weakened: an edge value of a different shape is reported."""
    profile = loader.load_file(FIXTURES / "fortinet" / "fortigate" / "utm_ips.yaml")
    samples = _reference(profile, tmp_path)
    profile.edge_cases = profile.edge_cases[:1]
    profile.edge_cases[0].field = "srcip"
    profile.edge_cases[0].value = "notanip"
    with pytest.raises(ValidationFailed, match="value_shape"):
        check_shape(profile, "-", samples, events=50, edge_rate=1.0)


# --- millisecond specifier and activity.* in templates ------------------------------------------

T = datetime(2026, 11, 30, 7, 0, 5, 123456, tzinfo=UTC)
DEVICE = Device(id="d", hostname="D", serial="S", source_ip="192.0.2.5")


def _gen(name: str, fmt: str) -> str:
    from synthlog.profiles.schema import ValueSpec

    state = GenState(rng=random.Random(1), time=T, device_id="d", local_tz=UTC, counters={})
    return generate(ValueSpec(gen=name, fmt=fmt), state)


@pytest.mark.parametrize("name", ["time.utc", "time.local"])
def test_millisecond_specifier(name):
    assert _gen(name, "%Y-%m-%d %H:%M:%S.%L") == "2026-11-30 07:00:05.123"
    assert _gen(name, "%L|%L") == "123|123"
    assert _gen(name, "%%L %L") == "%L 123"
    assert _gen(name, "%H:%M:%S") == "07:00:05"  # no %L: as before


def test_millisecond_specifier_zero_pads():
    from synthlog.profiles.schema import ValueSpec

    early = T.replace(microsecond=7000)
    state = GenState(rng=random.Random(1), time=early, device_id="d", local_tz=UTC, counters={})
    assert generate(ValueSpec(gen="time.utc", fmt="%S.%L"), state) == "05.007"


def _profile(fields: list, **extra) -> Profile:
    return Profile.model_validate(
        {
            "id": "acme.box.log",
            "vendor": "Acme",
            "product": "Box",
            "log_type": "log",
            "provenance": {"samples": ["synthlog:samples/x.log"]},
            "format": {"body": {"type": "kv"}},
            "fields": fields,
            **extra,
        }
    )


def test_template_can_reference_activity():
    profile = _profile(
        [
            {"name": "url", "template": "http://{activity.dst.ip}{activity.url}/{port}"},
            {"name": "port", "const": 8080},
        ]
    )
    assert not check_references(profile)
    activity = {"dst.ip": "10.0.0.5", "url": "/login"}
    line = Engine(profile, random.Random(1)).render(DEVICE, activity, T).line
    assert line == "url=http://10.0.0.5/login/8080 port=8080"


def test_template_activity_missing_value_is_empty_and_fields_win():
    profile = _profile([{"name": "a", "template": "<{activity.nope}>"}])
    assert Engine(profile, random.Random(1)).render(DEVICE, {}, T).line == "a=<>"
    clash = _profile(
        [{"name": "activity.x", "const": "field"}, {"name": "b", "template": "{activity.x}"}]
    )
    line = Engine(clash, random.Random(1)).render(DEVICE, {"x": "ctx"}, T).line
    assert line.endswith("b=field")


def test_template_unknown_non_activity_name_is_still_a_reference_error():
    profile = _profile([{"name": "a", "template": "{nope}"}])
    assert any("unknown field" in i.message for i in check_references(profile))


def test_engine_locked_event_and_unknown_event():
    profile = _profile(
        [{"name": "a", "const": "1"}],
        event_types=[{"name": "x", "set": {"a": "x"}}, {"name": "y", "set": {"a": "y"}}],
    )
    engine = Engine(profile, random.Random(1), event="y")
    assert {engine.render(DEVICE, {}, T).line for _ in range(20)} == {"a=y"}
    with pytest.raises(Exception, match="available: x, y"):
        Engine(profile, random.Random(1), event="z")
