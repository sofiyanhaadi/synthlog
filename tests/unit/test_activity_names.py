"""The host part of a URL (`dst.name`) and the Mode 1 activity of web and exploit profiles."""

from __future__ import annotations

import random
from datetime import UTC, datetime
from pathlib import Path

from synthlog.env.lab_default import LabEntities, lab_device
from synthlog.models.environment import EnvironmentFile
from synthlog.pipeline.activity import observes_exploit, synthetic_activity
from synthlog.profiles.loader import load_file
from synthlog.render.engine import Engine
from synthlog.scenario.activity import NetExploit
from synthlog.scenario.context import ScenarioContext

PROFILES = Path(__file__).resolve().parents[2] / "profiles"
ENV = EnvironmentFile.model_validate(
    {
        "segments": [
            {"name": "internet", "cidr": "203.0.113.0/24", "external": True},
            {"name": "dmz", "cidr": "10.10.50.0/24"},
        ],
        "hosts": [{"name": "portal", "ip": "10.10.50.20", "fqdn": "portal.example.com"}],
    }
)
START = datetime(2026, 11, 30, 7, tzinfo=UTC)
CTX = ScenarioContext(ENV, 1, START)


def _exploit(dst: str) -> NetExploit:
    return NetExploit.model_validate(
        {"type": "net.exploit", "src": "203.0.113.77", "dst": dst, "port": 80, "url": "/login"}
    )


def test_dst_name_is_the_fqdn_of_an_environment_host_and_the_ip_otherwise():
    to_host = CTX.activity(_exploit("host:portal"), "detected", "k")
    assert to_host["dst.name"] == "portal.example.com" and to_host["dst.ip"] == "10.10.50.20"
    assert to_host["src.name"] == "203.0.113.77"
    to_ip = CTX.activity(_exploit("10.10.50.99"), "detected", "k")
    assert to_ip["dst.name"] == "10.10.50.99"


def test_mode1_only_web_ports_carry_a_url_and_a_user_agent():
    rng = random.Random(5)
    seen = set()
    for _ in range(200):
        activity = synthetic_activity(rng)
        seen.add(activity["dst.port"])
        web = activity["dst.port"] in (80, 443)
        assert (activity["url"] is not None) == web
        assert (activity["user_agent"] is not None) == web
        assert activity["dst.name"] == activity["dst.ip"]
    assert seen == {80, 443, 22, 3389}


def test_mode1_exploit_activity_is_always_on_a_web_port():
    rng = random.Random(5)
    for _ in range(200):
        activity = synthetic_activity(rng, exploit=True)
        assert activity["dst.port"] in (80, 443) and activity["url"] is not None


def test_ips_profiles_get_the_exploit_activity_and_traffic_profiles_do_not():
    for path in ("panw/panos/threat", "fortinet/fortigate/utm_ips", "checkpoint/firewall/ips"):
        assert observes_exploit(load_file(PROFILES / f"{path}.yaml"))
    for path in ("panw/panos/traffic", "fortinet/fortigate/traffic"):
        assert not observes_exploit(load_file(PROFILES / f"{path}.yaml"))


def test_fortigate_traffic_policy_follows_the_interface_roles():
    profile = load_file(PROFILES / "fortinet/fortigate/traffic.yaml")
    engine = Engine(profile, random.Random(1), event="forward_accept")
    device = lab_device(profile, random.Random(1))
    host, user = LabEntities(1).pick(0)
    expected = {
        ("lan", "wan"): "Allow-LAN-to-Internet",
        ("wan", "dmz"): "Allow-WAN-to-DMZ",
        ("dmz", "wan"): "Allow-DMZ-to-Internet",
        ("wan", "lan"): "Allow-Internal-Other",  # no entry: the catch-all policy
    }
    for (src, dst), name in expected.items():
        activity = {**synthetic_activity(random.Random(2)), "src.intf_role": src}
        activity["dst.intf_role"] = dst
        line = engine.render(device, activity, START, host=host, user=user).line
        assert f'srcintfrole="{src}"' in line and f'policyname="{name}"' in line


def test_service_names_web_connections_only():
    for seed in range(40):
        activity = synthetic_activity(random.Random(seed))
        assert activity["service"] == ("web" if activity["dst.port"] in (80, 443) else None)


def _attacks(activity: dict, count: int) -> set[str]:
    profile = load_file(PROFILES / "fortinet/fortigate/utm_ips.yaml")
    engine = Engine(profile, random.Random(3), run={"seed": 3})
    device = lab_device(profile, random.Random(3))
    lines = [engine.render(device, activity, START).line for _ in range(count)]
    return {line.split(' attack="')[1].split('"')[0] for line in lines}


def test_mode1_draws_only_web_signatures():
    names = _attacks(synthetic_activity(random.Random(1), exploit=True), 400)
    assert len(names) > 10
    assert not [n for n in names if "SMB" in n or "Netlogon" in n]


def test_a_scenario_still_gets_the_smb_signature_by_its_cve():
    activity = {**synthetic_activity(random.Random(1)), "dst.port": 445, "cve": "CVE-2017-0144"}
    del activity["service"]  # scenario activities have none
    assert _attacks(activity, 5) == {"MS.SMB.Server.SMB1.Trans2.Secondary.Handling.Code.Execution"}


def _fortigate_ips(**exploit) -> str:
    activity = NetExploit.model_validate(
        {"type": "net.exploit", "src": "203.0.113.77", "dst": "host:portal", **exploit}
    )
    profile = load_file(PROFILES / "fortinet/fortigate/utm_ips.yaml")
    engine = Engine(profile, random.Random(3), run={"seed": 3})
    device = lab_device(profile, random.Random(3))
    return engine.render(device, CTX.activity(activity, "detected", "k"), START).line


def test_an_smb_attack_has_no_web_fields_in_the_ips_log():
    line = _fortigate_ips(port=445, cve="CVE-2017-0144")
    assert 'attack="MS.SMB.Server.SMB1.Trans2.Secondary.Handling.Code.Execution"' in line
    assert 'service="SMB"' in line and "dstport=445" in line
    for key in (" hostname=", " url=", " agent=", " httpmethod="):
        assert key not in line


def test_a_web_attack_keeps_its_web_fields_on_any_port():
    plain = _fortigate_ips(port=443, cve="CVE-2021-44228")
    assert ' hostname="portal.example.com"' in plain and ' url="/"' in plain
    assert " httpmethod=" in plain
    odd_port = _fortigate_ips(port=9200, cve="CVE-2021-44228", url="/login")
    assert ' url="/login"' in odd_port and ' hostname="portal.example.com"' in odd_port
