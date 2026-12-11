"""The Check Point profiles shipped in the repo library, and the Check Point lab gateway."""

from __future__ import annotations

import random
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from synthlog.env.lab_default import lab_device
from synthlog.pipeline.fire import render_lines
from synthlog.profiles import loader
from synthlog.profiles.scaffold import BRACKET_BODY
from synthlog.profiles.schema import SAMPLE_REF_RE, KvBody, check_references
from synthlog.validate.parsers import envelope
from synthlog.validate.parsers.kv import parse_kv
from synthlog.validate.shape import check_shape

ROOT = Path(__file__).parents[2]
LIBRARY = ROOT / "profiles"
FOLDER = LIBRARY / "checkpoint" / "firewall"
BUNDLED = ROOT / "samples" / "checkpoint" / "firewall" / "ips-log4shell.log"
BUNDLED_REF = "synthlog:samples/checkpoint/firewall/ips-log4shell.log"
START = datetime(2026, 11, 30, 7, 0, tzinfo=UTC)
IDS = ["checkpoint.firewall.firewall", "checkpoint.firewall.ips"]
BODY = KvBody.model_validate(BRACKET_BODY)


def _load(profile_id: str):
    return loader.load_file(FOLDER / f"{profile_id.rsplit('.', 1)[1]}.yaml")


def _pairs(line: str):
    split = envelope.split(line)
    assert split.type == "rfc5424"
    return parse_kv(split.body, BODY)


@pytest.mark.parametrize("profile_id", IDS)
def test_profile_loads_and_references_are_consistent(profile_id):
    profile = _load(profile_id)
    assert profile.id == profile_id and profile.revision == 2
    assert not check_references(profile)
    assert profile.status in {"validated", "approved"}
    assert profile.version_ref == "R81"
    assert profile.validation["wazuh"].decoders == ["checkpoint-smart1"]
    env = profile.format.envelope
    assert (env.type, env.facility, env.severity, env.timezone) == ("rfc5424", 16, 6, "utc")
    assert profile.format.body.model_dump(exclude_defaults=False) == BODY.model_dump()
    assert profile.provenance.authored_by.model == "claude-sonnet-5-5"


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
            # a value from a sample, or one marked synthetic (no vendor source checked)
            assert (item.verified and item.source in refs) or (
                item.synthetic and not item.verified and item.source == "synthetic"
            )
    for case in profile.edge_cases:
        assert case.source == "generic" or SAMPLE_REF_RE.match(case.source)


@pytest.mark.parametrize("profile_id", IDS)
def test_every_line_is_rfc5424_with_all_values_quoted(profile_id):
    profile = _load(profile_id)
    lines = render_lines(profile, seed=7, start=START, interval=1.0, count=80)
    assert lines == render_lines(profile, seed=7, start=START, interval=1.0, count=80)
    for line in lines:
        assert line.startswith("<134>1 2026-11-30T07:0")
        assert " CP-GW-01 CheckPoint " in line
        pairs = _pairs(line)
        assert all(p.quoted for p in pairs)
        keys = [p.key for p in pairs]
        assert keys[:2] == ["action", "flags"] and keys.index("loguid") < keys.index("origin")
        assert keys.index("sequencenum") < keys.index("time") < keys.index("version")
    # the PID of the sending process is the same on every line
    assert len({line.split(" ")[5] for line in lines}) == 1


@pytest.mark.parametrize("profile_id", IDS)
def test_policy_tag_escapes_its_closing_bracket(profile_id):
    line = render_lines(_load(profile_id), seed=1, start=START, interval=1.0, count=1)[0]
    assert r'policy_name=DC_Policy\]"; ' in line
    tag = next(p.value for p in _pairs(line) if p.key == "__policy_id_tag")
    assert tag.endswith("policy_name=DC_Policy]") and tag.startswith("product=VPN-1 & FireWall-1[")


def test_firewall_event_types_cover_accept_drop_reject():
    profile = _load("checkpoint.firewall.firewall")
    assert {e.name for e in profile.event_types} == {
        "connection_accept",
        "connection_drop",
        "connection_reject",
    }
    routes = {o.when["outcome"]: o.event_type for o in profile.observes}
    assert routes == {"allowed": "connection_accept", "blocked": "connection_drop"}
    lines = render_lines(profile, seed=3, start=START, interval=1.0, count=150)
    seen = set()
    for line in lines:
        values = {p.key: p.value for p in _pairs(line)}
        assert values["action"] == values["rule_action"]
        assert values["product"] == "VPN-1 & FireWall-1"
        seen.add((values["action"], values["rule_name"]))
    assert seen == {
        ("Accept", "Allow rule"),
        ("Drop", "Cleanup rule"),
        ("Reject", "Cleanup rule"),
    }


def test_ips_pool_holds_the_sample_entry_and_one_marked_synthetic():
    profile = _load("checkpoint.firewall.ips")
    pool = profile.pools["protections"]
    assert len(pool) == 2
    log4shell = next(i for i in pool if i.model_extra.get("cve") == "CVE-2021-44228")
    assert log4shell.verified and log4shell.source == BUNDLED_REF
    assert log4shell.model_extra["protection_id"] == "asm_dynamic_prop_CVE_2021_44228"
    assert log4shell.model_extra["protection_name"] == (
        "Apache Log4j Remote Code Execution (CVE-2021-44228)"
    )
    other = next(i for i in pool if i is not log4shell)
    assert other.synthetic and not other.verified and other.source == "synthetic"
    assert other.model_extra["cve"] == "CVE-2017-5638"


def test_ips_lines_carry_protection_and_action():
    profile = _load("checkpoint.firewall.ips")
    lines = render_lines(profile, seed=2, start=START, interval=1.0, count=80)
    actions = set()
    for line in lines:
        values = {p.key: p.value for p in _pairs(line)}
        assert values["product"] == "SmartDefense" and values["protection_type"] == "IPS"
        assert values["protection_name"] == values["attack_info"]
        actions.add(values["action"])
    assert actions == {"Prevent", "Detect"}
    assert any('protection_id:"asm_dynamic_prop_CVE_2021_44228"' in x for x in lines)


def test_bundled_sample_escapes_the_policy_tag_bracket():
    raw = BUNDLED.read_text(encoding="utf-8").strip()
    assert r'policy_name=DC_Policy\]"; ' in raw
    values = {p.key: p.value for p in _pairs(raw)}
    assert values["__policy_id_tag"].endswith("policy_name=DC_Policy]")
    assert values["protection_type"] == "IPS" and values["user_agent"].startswith("${jndi:ldap://")


def test_ips_shape_check_against_the_bundled_sample():
    """Elastic samples are not available in tests; the repo's own sample is."""
    profile = _load("checkpoint.firewall.ips")
    provenance = profile.provenance.model_copy(update={"samples": [BUNDLED_REF]})
    local = profile.model_copy(update={"provenance": provenance})
    result = check_shape(local, "ips.yaml", ROOT / "no-such-samples-dir")
    assert result.passed and result.samples[0].selected == 1


def test_firewall_shape_check_against_a_hand_written_line(tmp_path):
    sample = tmp_path / "s" / "elastic-integrations" / "7500e656aa" / "packages" / "x" / "t.log"
    sample.parent.mkdir(parents=True)
    keys = (
        "action flags ifdir ifname logid loguid origin originsicname sequencenum time version "
        "__policy_id_tag dst inzone layer_name layer_uuid match_id parent_rule rule_action "
        "rule_name rule_uid outzone product proto s_port service service_id src"
    ).split()
    values = {k: "1" for k in keys} | {
        "action": "Accept",
        "ifdir": "inbound",
        "ifname": "eth0",
        "inzone": "External",
        "outzone": "Internal",
        "loguid": "{0x1,0x2,0x3,0x4}",
        "originsicname": "CN=gw1,O=mgmt..abc123",
        "__policy_id_tag": "product=VPN-1 & FireWall-1[db_tag={X};policy_name=P\\]",
        "layer_name": "Network",
        "layer_uuid": "63b7fe60-76d2-4287-bca5-21af87337b0a",
        "rule_action": "Accept",
        "rule_name": "Allow rule",
        "rule_uid": "5d1e0c7a-93b4-4f6e-a2c8-7b3f9e1d4a60",
        "product": "VPN-1 & FireWall-1",
        "dst": "10.0.0.2",
        "src": "198.51.100.2",
        "origin": "192.0.2.1",
        "service_id": "http",
    }
    body = "; ".join(f'{k}:"{v}"' for k, v in values.items())
    sample.write_text(
        f"<134>1 2026-03-01T10:00:00Z gw1 CheckPoint 99 - [{body}]\n", encoding="utf-8"
    )
    profile = _load("checkpoint.firewall.firewall")
    ref = "elastic-integrations@7500e656:packages/x/t.log"
    provenance = profile.provenance.model_copy(update={"samples": [ref]})
    local = profile.model_copy(update={"provenance": provenance})
    result = check_shape(local, "firewall.yaml", tmp_path / "s")
    assert result.passed and result.samples[0].selected == 1


# --- lab device -------------------------------------------------------------------------------


def test_lab_has_a_check_point_gateway_managed_by_cp_mgmt_01():
    device = lab_device(_load("checkpoint.firewall.firewall"), random.Random(7))
    assert (device.id, device.hostname) == ("cp-gw-01", "CP-GW-01")
    assert device.mgmt_hostname == "CP-MGMT-01"
    assert device.sicname.startswith("CN=CP-GW-01,O=CP-MGMT-01..")
    assert 1000 <= device.procid <= 32000
    assert device.source_ip.startswith("192.0.2.")  # documentation range, like the others
    again = lab_device(_load("checkpoint.firewall.ips"), random.Random(7))
    assert again == device  # both profiles share one gateway


def test_other_lab_devices_are_unchanged():
    fgt = lab_device(
        loader.load_file(LIBRARY / "fortinet" / "fortigate" / "traffic.yaml"), random.Random(7)
    )
    pa = lab_device(loader.load_file(LIBRARY / "panw" / "panos" / "traffic.yaml"), random.Random(7))
    assert (fgt.id, fgt.hostname, fgt.mgmt_hostname) == ("fgt-lab-01", "FGT-LAB-01", "")
    assert (pa.id, pa.hostname, pa.procid) == ("pa-lab-01", "PA-LAB-01", 0)


def test_library_profile_files_parse_as_yaml_with_the_bracket_body():
    for profile_id in IDS:
        data = yaml.safe_load((FOLDER / f"{profile_id.rsplit('.', 1)[1]}.yaml").read_text("utf-8"))
        assert data["format"]["body"]["escape"] == BRACKET_BODY["escape"]
