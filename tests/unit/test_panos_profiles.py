"""The PAN-OS profiles shipped in the repo library."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from synthlog.pipeline.fire import render_lines
from synthlog.profiles import loader
from synthlog.profiles.schema import SAMPLE_REF_RE, CsvBody, check_references
from synthlog.validate.parsers import envelope
from synthlog.validate.parsers.csv import parse_csv
from synthlog.validate.shape import check_shape

ROOT = Path(__file__).parents[2]
LIBRARY = ROOT / "profiles"
FOLDER = LIBRARY / "panw" / "panos"
BUNDLED_REF = "synthlog:samples/panw/panos/threat-vulnerability-log4shell.log"
START = datetime(2026, 12, 4, 7, 0, tzinfo=UTC)
COLUMNS = {"panw.panos.threat": 121, "panw.panos.traffic": 115}
REVISIONS = {"panw.panos.threat": 3, "panw.panos.traffic": 4}


def _load(profile_id: str):
    return loader.load_file(FOLDER / f"{profile_id.rsplit('.', 1)[1]}.yaml")


@pytest.mark.parametrize("profile_id", COLUMNS)
def test_profile_loads_and_references_are_consistent(profile_id):
    profile = _load(profile_id)
    assert profile.id == profile_id and profile.revision == REVISIONS[profile_id]
    assert not check_references(profile)
    assert profile.status in {"validated", "approved"}
    assert profile.version_ref == "PAN-OS 11.0"
    assert profile.validation["wazuh"].decoders == ["paloalto"]
    assert profile.format.envelope.type == "rfc3164" and profile.format.body.type == "csv"
    assert (profile.format.envelope.facility, profile.format.envelope.severity) == (1, 6)
    assert len([f for f in profile.fields if not f.internal]) == COLUMNS[profile_id]
    assert profile.provenance.authored_by.model == "claude-sonnet-5-5"


@pytest.mark.parametrize("profile_id", COLUMNS)
def test_library_discovery_finds_it(profile_id):
    found, invalid = loader.discover(LIBRARY)
    assert profile_id in found and not invalid


@pytest.mark.parametrize("profile_id", COLUMNS)
def test_provenance_and_pool_sources_are_shareable_refs(profile_id):
    profile = _load(profile_id)
    refs = profile.provenance.samples
    assert all(SAMPLE_REF_RE.match(r) for r in refs)
    for items in profile.pools.values():
        for item in items:
            if item.verified:
                assert item.source in refs
    for case in profile.edge_cases:
        assert case.source == "generic" or SAMPLE_REF_RE.match(case.source)


@pytest.mark.parametrize("profile_id", COLUMNS)
def test_every_line_has_the_documented_column_count(profile_id):
    profile = _load(profile_id)
    lines = render_lines(profile, seed=7, start=START, interval=1.0, count=80)
    assert lines == render_lines(profile, seed=7, start=START, interval=1.0, count=80)
    for line in lines:
        split = envelope.split(line)
        assert split.type == "rfc3164"
        assert len(parse_csv(split.body, CsvBody(type="csv"))) == COLUMNS[profile_id]
    assert lines[0].startswith("<14>Dec  4 07:00:00 PA-LAB-01 1,2026/12/04 07:00:00,0132")


def test_threat_pool_has_verified_log4shell_signature():
    profile = _load("panw.panos.threat")
    items = [i for i in profile.pools["threats"] if i.model_extra.get("cve") == "CVE-2021-44228"]
    assert len(items) == 1
    item = items[0]
    assert item.verified and item.source == BUNDLED_REF
    assert item.model_extra["id"] == 91991
    assert item.model_extra["threatid"] == "Apache Log4j Remote Code Execution Vulnerability(91991)"
    assert item.model_extra["severity"] == "critical"
    others = [i for i in profile.pools["threats"] if i is not item]
    # the other entries are marked synthetic: no Threat Vault page was checked for them
    assert others and all(i.synthetic and i.source == "synthetic" for i in others)


def test_threat_id_matches_name_and_id_of_every_pool_entry():
    for item in _load("panw.panos.threat").pools["threats"]:
        extra = item.model_extra
        assert extra["threatid"] == f"{extra['name']}({extra['id']})"


def test_threat_lines_carry_the_log4shell_columns():
    profile = _load("panw.panos.threat")
    activity_free = render_lines(profile, seed=2, start=START, interval=1.0, count=40)
    assert any(
        "Apache Log4j Remote Code Execution Vulnerability(91991),any,critical," in x
        for x in activity_free
    )
    assert all(",THREAT,vulnerability,2562," in x for x in activity_free)
    assert all('"used-by-malware,able-to-transfer-file,' in x for x in activity_free)


def test_threat_observes_maps_outcome_to_action():
    profile = _load("panw.panos.threat")
    inline = next(o for o in profile.observes if o.when == {"device_inline": True})
    assert inline.activity == "net.exploit"
    assert inline.set["action"].map == {"blocked": "reset-both", "detected": "alert"}


def test_traffic_event_types_cover_end_drop_deny():
    profile = _load("panw.panos.traffic")
    assert {e.name for e in profile.event_types} == {"traffic_end", "traffic_drop", "traffic_deny"}
    routes = {o.when["outcome"]: o.event_type for o in profile.observes}
    assert routes == {"allowed": "traffic_end", "blocked": "traffic_deny"}
    lines = render_lines(profile, seed=3, start=START, interval=1.0, count=150)
    cells = [parse_csv(envelope.split(x).body, CsvBody(type="csv")) for x in lines]
    seen = {(c[4].value, c[30].value, c[46].value) for c in cells}
    assert seen == {
        ("end", "allow", "tcp-fin"),
        ("drop", "drop", "policy-deny"),
        ("deny", "deny", "policy-deny"),
    }
    blocked = [c for c in cells if c[4].value != "end"]
    assert all(c[31].value == "0" and c[32].value == "0" for c in blocked)  # no bytes moved


def test_threat_shape_check_against_the_bundled_sample():
    """Elastic samples are not available in tests; the repo's own sample is."""
    profile = _load("panw.panos.threat")
    fields = [
        f.model_copy(update={"quote": "auto"}) if f.name == "misc" else f for f in profile.fields
    ]  # the bundled line writes the URL column bare
    provenance = profile.provenance.model_copy(update={"samples": [BUNDLED_REF]})
    local = profile.model_copy(update={"provenance": provenance, "fields": fields})
    result = check_shape(local, "threat.yaml", ROOT / "no-such-samples-dir")
    assert result.passed and result.samples[0].selected == 1
