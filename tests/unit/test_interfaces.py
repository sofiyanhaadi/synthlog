"""Firewall interfaces and zones in Mode 2 come from the environment device."""

from __future__ import annotations

from datetime import UTC, datetime

from synthlog.models.environment import EnvironmentFile
from synthlog.scenario.context import ScenarioContext

ENV = EnvironmentFile.model_validate(
    {
        "segments": [
            {"name": "internet", "cidr": "203.0.113.0/24", "external": True},
            {"name": "dmz", "cidr": "10.10.50.0/24"},
            {"name": "user_lan", "cidr": "10.20.0.0/16"},
            {"name": "servers", "cidr": "10.30.0.0/24"},
        ],
        "hosts": [{"name": "portal", "ip": "10.10.50.20", "role": "web"}],
        "devices": [
            {
                "id": "fgt",
                "profile_family": "fortinet.fortigate",
                "interfaces": {
                    "port1": {"segment": "internet", "role": "wan"},
                    "port5": {"segment": "dmz", "role": "dmz"},
                    "port6": {"segment": "user_lan", "role": "lan"},
                },
            },
            {
                "id": "pa",
                "profile_family": "panw.panos",
                "interfaces": {
                    "ethernet1/1": {"segment": "internet", "zone": "untrust"},
                    "ethernet1/3": {"segment": "dmz"},
                },
            },
        ],
    }
)
CTX = ScenarioContext(ENV, 1, datetime(2026, 11, 30, 7, tzinfo=UTC))
FGT, PA = ENV.devices


def test_lan_to_internet_uses_the_lan_and_wan_ports():
    out = CTX.interfaces(FGT, {"src.ip": "10.20.31.45", "dst.ip": "203.0.113.9"})
    assert out == {
        "src.intf": "port6",
        "src.intf_role": "lan",
        "src.zone": "user_lan",
        "dst.intf": "port1",
        "dst.intf_role": "wan",
        "dst.zone": "internet",
    }


def test_an_address_outside_every_segment_is_on_the_external_interface():
    out = CTX.interfaces(FGT, {"src.ip": "8.8.8.8", "dst.host": "portal", "dst.ip": "10.10.50.20"})
    assert out["src.intf"] == "port1"
    assert out["dst.intf"] == "port5"


def test_zone_is_the_interface_zone_else_the_segment_name_and_no_role_is_left_out():
    out = CTX.interfaces(PA, {"src.ip": "203.0.113.77", "dst.ip": "10.10.50.20"})
    assert out == {
        "src.intf": "ethernet1/1",
        "src.zone": "untrust",
        "dst.intf": "ethernet1/3",
        "dst.zone": "dmz",
    }


def test_a_segment_without_an_interface_on_the_device_is_left_to_the_profile_default():
    out = CTX.interfaces(PA, {"src.ip": "10.30.0.5", "dst.ip": "10.10.50.20"})
    assert "src.intf" not in out and "src.zone" not in out
    assert out["dst.intf"] == "ethernet1/3"
