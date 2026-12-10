"""Observation router (SPEC 4.4.3) on a small environment whose paths are known."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import TypeAdapter, ValidationError

from synthlog.models.environment import EnvironmentFile
from synthlog.profiles.loader import load_file
from synthlog.scenario.activity import Activity, Endpoint
from synthlog.scenario.router import RouteError, Router

LIBRARY = Path(__file__).parents[2] / "profiles"
PROFILES = [load_file(p) for p in sorted(LIBRARY.rglob("*.yaml"))]

# internet --(fgt: wan/dmz/lan, inline, ips)-- dmz, user_lan
# internet --(pa: inline, threat)-- dmz
# servers  --(cp: lan/servers, monitor only, ips)-- user_lan
ENV = EnvironmentFile.model_validate(
    {
        "id": "routertest",
        "segments": [
            {"name": "internet", "cidr": "203.0.113.0/24", "external": True},
            {"name": "dmz", "cidr": "10.10.50.0/24"},
            {"name": "user_lan", "cidr": "10.20.0.0/16"},
            {"name": "servers", "cidr": "10.30.0.0/24"},
        ],
        "users": [{"name": "finance.user01"}],
        "hosts": [
            {
                "name": "FIN-LT-0231",
                "ip": "10.20.31.45",
                "owner": "finance.user01",
                "agents": ["windows_security", "sysmon"],
            },
            {"name": "portal", "ip": "10.10.50.20"},
            {"name": "db01", "ip": "10.30.0.10", "agents": ["sysmon"]},
        ],
        "devices": [
            {
                "id": "fgt",
                "profile_family": "fortinet.fortigate",
                "inline": True,
                "interfaces": {
                    "port1": {"segment": "internet"},
                    "port5": {"segment": "dmz"},
                    "port6": {"segment": "user_lan"},
                },
                "features": ["ips"],
            },
            {
                "id": "pa",
                "profile_family": "panw.panos",
                "inline": True,
                "interfaces": {"e1/1": {"segment": "internet"}, "e1/3": {"segment": "dmz"}},
                "features": ["threat"],
            },
            {
                "id": "cp",
                "profile_family": "checkpoint.firewall",
                "inline": False,
                "interfaces": {"eth1": {"segment": "user_lan"}, "eth2": {"segment": "servers"}},
                "features": ["ips"],
            },
            {"id": "v1", "profile_family": "trendmicro.vision_one", "tenant": "routertest"},
        ],
    }
)
ROUTER = Router(ENV, PROFILES)
parse = TypeAdapter(Activity).validate_python


def seen(result):
    return [
        (o.observer, o.profile_id.rsplit(".", 1)[1], o.event_type, o.outcome)
        for o in result.observations
    ]


def test_inbound_connection_is_seen_by_every_device_between_the_segments():
    act = parse({"type": "net.connection", "src": "203.0.113.7", "dst": "portal", "port": 443})
    assert seen(ROUTER.route(act)) == [
        ("fgt", "traffic", "forward_accept", "allowed"),
        ("pa", "traffic", "traffic_end", "allowed"),
    ]


def test_connection_inside_one_segment_is_seen_by_nobody_and_warns():
    act = parse({"type": "net.connection", "src": "10.20.0.5", "dst": "FIN-LT-0231", "port": 445})
    result = ROUTER.route(act)
    assert result.observations == []
    assert result.warnings == ["activity: net.connection is not recorded by any device or agent"]


def test_device_only_on_one_side_does_not_see_it():
    act = parse({"type": "net.connection", "src": "FIN-LT-0231", "dst": "db01", "port": 1433})
    assert seen(ROUTER.route(act)) == [("cp", "firewall", "connection_accept", "allowed")]


def test_blocked_stops_at_the_first_inline_device():
    act = parse(
        {
            "type": "net.connection",
            "src": "203.0.113.7",
            "dst": "portal",
            "port": 22,
            "outcome": "blocked",
        }
    )
    result = ROUTER.route(act)
    assert seen(result) == [("fgt", "traffic", "forward_deny", "blocked")]
    assert result.blocked_by == "fgt"


def test_forced_path_sets_the_order_and_who_blocks():
    act = parse(
        {
            "type": "net.connection",
            "src": "203.0.113.7",
            "dst": "portal",
            "port": 22,
            "outcome": "blocked",
            "path": ["pa", "fgt"],
        }
    )
    assert seen(ROUTER.route(act)) == [("pa", "traffic", "traffic_deny", "blocked")]


def test_devices_before_the_blocker_see_the_traffic_pass():
    act = parse(
        {
            "type": "net.connection",
            "src": "FIN-LT-0231",
            "dst": "db01",
            "port": 1433,
            "outcome": "blocked",
            "path": ["cp", "fgt"],
        }
    )
    result = ROUTER.route(act)
    assert seen(result) == [
        ("cp", "firewall", "connection_accept", "allowed"),
        ("fgt", "traffic", "forward_deny", "blocked"),
    ]


def test_blocked_with_no_inline_device_is_logged_as_passing_with_a_warning():
    act = parse(
        {
            "type": "net.connection",
            "src": "FIN-LT-0231",
            "dst": "db01",
            "port": 1433,
            "outcome": "blocked",
        }
    )
    result = ROUTER.route(act)
    assert seen(result) == [("cp", "firewall", "connection_accept", "allowed")]
    assert result.blocked_by is None
    assert "no inline device" in result.warnings[0]


def test_exploit_needs_an_ips_feature_and_maps_the_action():
    act = parse(
        {
            "type": "net.exploit",
            "src": {"ip": "203.0.113.7", "country": "Russian Federation"},
            "dst": "portal",
            "port": 443,
            "cve": "CVE-2021-44228",
        }
    )
    result = ROUTER.route(act)
    assert seen(result) == [
        ("fgt", "utm_ips", "utm_ips_signature", "detected"),
        ("pa", "threat", "threat_vulnerability", "detected"),
    ]
    assert result.observations[0].set["action"].from_ == "activity.outcome"


def test_exploit_skips_a_device_without_ips():
    env = ENV.model_copy(deep=True)
    env.devices[0].features = []
    act = parse(
        {
            "type": "net.exploit",
            "src": "203.0.113.7",
            "dst": "portal",
            "port": 443,
            "outcome": "blocked",
        }
    )
    result = Router(env, PROFILES).route(act)
    assert seen(result) == [("pa", "threat", "threat_vulnerability", "blocked")]


def test_monitor_only_device_uses_its_not_inline_event_type():
    act = parse({"type": "net.exploit", "src": "FIN-LT-0231", "dst": "db01", "port": 1433})
    assert seen(ROUTER.route(act)) == [("cp", "ips", "ips_detect", "detected")]


def test_host_agents_record_host_and_auth_activities():
    logon = parse(
        {
            "type": "auth.logon",
            "host": "FIN-LT-0231",
            "user": "finance.user01",
            "outcome": "failure",
        }
    )
    assert seen(ROUTER.route(logon)) == [
        ("FIN-LT-0231/windows_security", "security", "logon_failed_bad_password", "failure")
    ]
    proc = parse({"type": "host.process", "host": "db01", "image": "C:\\Windows\\notepad.exe"})
    assert seen(ROUTER.route(proc)) == [("db01/sysmon", "sysmon", "process_create", None)]
    fil = parse(
        {"type": "host.file", "host": "fin-lt-0231", "process": "x.exe", "path": "C:\\Temp\\a.txt"}
    )
    assert seen(ROUTER.route(fil)) == [("FIN-LT-0231/sysmon", "sysmon", "file_create", None)]


def test_host_without_a_matching_agent_warns():
    act = parse({"type": "auth.logon", "host": "db01", "user": "x"})
    result = ROUTER.route(act)
    assert result.observations == []
    assert len(result.warnings) == 1


def test_unknown_references_are_errors_with_a_path():
    with pytest.raises(RouteError) as err:
        ROUTER.route(parse({"type": "net.connection", "src": "nohost", "dst": "portal", "port": 1}))
    assert err.value.path == "activity.src.host"
    with pytest.raises(RouteError) as err:
        ROUTER.route(
            parse(
                {
                    "type": "net.connection",
                    "src": "203.0.113.7",
                    "dst": "portal",
                    "port": 1,
                    "path": ["fgt", "nope"],
                }
            )
        )
    assert err.value.path == "activity.path.1"
    with pytest.raises(RouteError):
        ROUTER.route(parse({"type": "auth.logon", "host": "ghost", "user": "x"}))


def test_address_outside_every_segment_is_external():
    act = parse({"type": "net.connection", "src": "198.51.100.9", "dst": "portal", "port": 80})
    assert [o.observer for o in ROUTER.route(act).observations] == ["fgt", "pa"]


def test_activity_model_rejects_bad_input():
    with pytest.raises(ValidationError):
        Endpoint.model_validate({"host": "a", "ip": "10.0.0.1"})
    with pytest.raises(ValidationError):
        parse({"type": "net.connection", "src": "a", "dst": "b", "port": 1, "outcome": "dropped"})
    with pytest.raises(ValidationError):
        parse({"type": "host.file", "host": "a", "process": "p", "path": "x", "bogus": 1})
    with pytest.raises(ValidationError):
        parse({"type": "net.teleport", "src": "a"})


def test_spec_shorthands_host_prefix_and_count():
    act = parse(
        {"type": "net.exploit", "src": "203.0.113.77", "dst": "host:portal", "port": 80, "count": 3}
    )
    assert act.dst.host == "portal" and act.count == 3
    assert [o.observer for o in ROUTER.route(act).observations] == ["fgt", "pa"]


def test_logon_event_type_follows_logon_type_reason_and_privilege():
    def types(**attrs):
        act = parse({"type": "auth.logon", "host": "FIN-LT-0231", "user": "u", **attrs})
        return [o.event_type for o in ROUTER.route(act).observations]

    assert types(logon_type=2) == ["logon_interactive"]
    assert types() == ["logon_network"]
    assert types(logon_type=10, privileged=True) == [
        "logon_remote_interactive",
        "special_privileges",
    ]
    assert types(outcome="failure") == ["logon_failed_bad_password"]
    assert types(outcome="failure", reason="unknown_user") == ["logon_failed_unknown_user"]
    assert types(outcome="failure", privileged=True) == ["logon_failed_bad_password"]
    assert types(logon_type=5) == []  # service logons are not in the profile


def test_reason_is_dropped_on_success():
    act = parse({"type": "auth.logon", "host": "x", "user": "u", "reason": "unknown_user"})
    assert act.reason is None
