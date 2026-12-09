"""The FortiGate profiles shipped in the repo library."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from synthlog.pipeline.fire import render_lines
from synthlog.profiles import loader
from synthlog.profiles.schema import SAMPLE_REF_RE, check_references
from synthlog.validate.shape import check_shape

ROOT = Path(__file__).parents[2]
LIBRARY = ROOT / "profiles"
FOLDER = LIBRARY / "fortinet" / "fortigate"
BUNDLED_REF = "synthlog:samples/fortinet_fortigate/log/utm-ips-log4shell.log"
START = datetime(2026, 11, 30, 7, 0, tzinfo=UTC)
IDS = ["fortinet.fortigate.utm_ips", "fortinet.fortigate.traffic"]
VENDOR_DOCS = "https://www.fortiguard.com/encyclopedia/ips/"


def _load(profile_id: str):
    return loader.load_file(FOLDER / f"{profile_id.rsplit('.', 1)[1]}.yaml")


@pytest.mark.parametrize("profile_id", IDS)
def test_profile_loads_and_references_are_consistent(profile_id):
    profile = _load(profile_id)
    assert profile.id == profile_id
    assert not check_references(profile)
    assert profile.status in {"validated", "approved"}
    assert profile.validation["wazuh"].decoders == [
        "fortigate-firewall-v5",
        "fortigate-firewall-v6",
    ]
    assert profile.format.envelope.type == "pri" and profile.format.body.type == "kv"


@pytest.mark.parametrize("profile_id", IDS)
def test_library_discovery_finds_it(profile_id):
    found, invalid = loader.discover(LIBRARY)
    assert profile_id in found and not invalid


@pytest.mark.parametrize("profile_id", IDS)
def test_provenance_and_pool_sources_are_shareable_refs(profile_id):
    profile = _load(profile_id)
    refs = profile.provenance.samples
    assert all(SAMPLE_REF_RE.match(r) for r in refs)
    for items in profile.pools.values():
        for item in items:
            if item.verified:
                # a verified value cites a sample the profile lists, or the vendor's own page
                # (the IPS seed, checked on the FortiGuard Encyclopedia)
                assert item.source in refs or item.source.startswith(VENDOR_DOCS)
    for case in profile.edge_cases:
        assert case.source == "generic" or SAMPLE_REF_RE.match(case.source)


@pytest.mark.parametrize("profile_id", IDS)
def test_renders_every_event_type_deterministically(profile_id):
    profile = _load(profile_id)
    lines = render_lines(profile, seed=7, start=START, interval=1.0, count=60)
    assert lines == render_lines(profile, seed=7, start=START, interval=1.0, count=60)
    assert all(line.startswith("<189>") or line.startswith("<185>") for line in lines)
    assert all("date=2026-11-30 time=07:" in line for line in lines[:5])
    kind = profile.log_type.split("/")[0]  # utm or traffic
    assert all(f' type="{kind}" ' in line for line in lines)


def test_ips_pool_has_verified_log4shell_signature():
    profile = _load("fortinet.fortigate.utm_ips")
    log4shell = [
        i for i in profile.pools["ips_signatures"] if i.model_extra.get("cve") == "CVE-2021-44228"
    ]
    assert len(log4shell) == 1
    item = log4shell[0]
    assert item.verified and item.source == BUNDLED_REF
    assert item.model_extra["id"] == 51006
    assert item.model_extra["name"] == "Apache.Log4j.Error.Log.Remote.Code.Execution"


def test_ips_observes_maps_outcome_to_action():
    profile = _load("fortinet.fortigate.utm_ips")
    inline = next(o for o in profile.observes if o.when == {"device_inline": True})
    assert inline.activity == "net.exploit"
    assert inline.set["action"].map == {"blocked": "dropped", "detected": "detected"}


def test_traffic_observes_routes_connections_to_event_types():
    profile = _load("fortinet.fortigate.traffic")
    routes = {o.when["outcome"]: o.event_type for o in profile.observes}
    assert routes == {"allowed": "forward_accept", "blocked": "forward_deny"}
    assert {e.name for e in profile.event_types} >= {"forward_accept", "forward_deny"}


def test_traffic_actions_follow_event_types():
    profile = _load("fortinet.fortigate.traffic")
    lines = render_lines(profile, seed=3, start=START, interval=1.0, count=120)
    actions = {line.split(' action="')[1].split('"')[0] for line in lines}
    assert actions == {"accept", "close", "deny"}
    deny = [line for line in lines if 'action="deny"' in line]
    assert deny and all("policyid=0 " in line and "poluuid" not in line for line in deny)


def test_proto_is_numeric_and_tz_comes_from_the_device():
    for profile_id in IDS:
        line = render_lines(_load(profile_id), seed=1, start=START, interval=1.0, count=1)[0]
        assert " proto=6 " in line and ' tz="+0000" ' in line


def test_ips_shape_check_against_the_bundled_sample():
    """Elastic samples are not available in tests; the repo's own sample is."""
    profile = _load("fortinet.fortigate.utm_ips")
    provenance = profile.provenance.model_copy(update={"samples": [BUNDLED_REF]})
    fields = [f for f in profile.fields if f.name != "forwardedfor"]  # not in the bundled line
    local = profile.model_copy(update={"provenance": provenance, "fields": fields})
    result = check_shape(local, "utm_ips.yaml", ROOT / "no-such-samples-dir")
    assert result.passed and result.samples[0].selected == 1
