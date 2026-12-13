"""The Cisco ASA profile: message layout, connection direction and numbers, Mode 1 and Mode 2."""

from __future__ import annotations

import random
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from synthlog.env.lab_default import lab_device
from synthlog.models.environment import EnvironmentFile
from synthlog.pipeline.activity import synthetic_activity
from synthlog.pipeline.fire import render_lines
from synthlog.profiles.loader import load_file
from synthlog.profiles.schema import check_references
from synthlog.render.engine import Engine
from synthlog.scenario.activity import NetConnection
from synthlog.scenario.context import ScenarioContext
from synthlog.scenario.router import Router

ROOT = Path(__file__).parents[2]
PROFILE = load_file(ROOT / "profiles" / "cisco" / "asa" / "traffic.yaml")
START = datetime(2026, 11, 30, 7, tzinfo=UTC)
ENV = EnvironmentFile.model_validate(
    {
        "segments": [
            {"name": "internet", "cidr": "203.0.113.0/24", "external": True},
            {"name": "dmz", "cidr": "10.10.50.0/24"},
            {"name": "lan", "cidr": "10.20.0.0/16"},
        ],
        "devices": [
            {
                "id": "asa-hq",
                "profile_family": "cisco.asa",
                "hostname": "ASA-HQ-01",
                "inline": True,
                "interfaces": {
                    "outside": {"segment": "internet", "role": "wan"},
                    "dmz": {"segment": "dmz", "role": "dmz"},
                    "inside": {"segment": "lan", "role": "lan"},
                },
            }
        ],
    }
)
WEB, DMZ, LAN = "203.0.113.5", "10.10.50.20", "10.20.1.7"


def _mode2(key: str = "k", **activity: Any) -> list[str]:
    """The lines asa-hq writes for one connection, without the header."""
    conn = NetConnection.model_validate({"type": "net.connection", **activity})
    context = ScenarioContext(ENV, 1, START)
    engine = Engine(PROFILE, random.Random(1))
    device = ENV.devices[0]
    lines = []
    for obs in Router(ENV, [PROFILE]).route(conn).observations:
        values = context.activity(conn, obs.outcome, key)
        values.update(context.interfaces(device, values))
        values.update(context.connection(device, values, key))
        plan = engine.variant(obs.event_type, obs.set)
        lines.append(engine.render(context.device(device, PROFILE), values, START, plan=plan).line)
    return lines


def test_profile_loads_and_is_consistent():
    assert PROFILE.id == "cisco.asa.traffic" and not check_references(PROFILE)
    assert PROFILE.validation["wazuh"].decoders == ["cisco-asa"]


HEADER = re.compile(r"<(\d+)>Nov 30 2026 \d\d:\d\d:\d\d ASA-LAB-01 : %ASA-(\d)-(\d{6}): (.+)")


def test_mode1_lines_fit_their_message():
    lines = render_lines(PROFILE, seed=4, start=START, interval=1.0, count=400)
    seen = set()
    for line in lines:
        match = HEADER.fullmatch(line)
        assert match, line
        pri, level, number, text = match.groups()
        assert int(pri) == 20 * 8 + int(level)
        assert level == ("4" if number == "106023" else "6")
        seen.add(number)
        if number in ("302015", "302016"):  # a UDP connection goes to a UDP service
            assert re.search(r" to dmz:[\d.]+/53\b", text), line
        if number in ("302020", "302021"):
            assert re.search(r"gaddr ([\d.]+)/0 laddr \1/0 type 8 code 0 $", text), line
        assert "None" not in line and "{" not in line
    assert seen == {"302013", "302014", "302015", "302016", "302020", "302021", "106023"}


def test_inbound_connection_names_the_source_first():
    built, teardown = _mode2(src=WEB, dst=DMZ, port=443, bytes=1234)
    port = built.split(f"{WEB}/")[1].split(" ")[0]
    assert "Built inbound TCP connection " in built
    assert f" for outside:{WEB}/{port} ({WEB}/{port}) to dmz:{DMZ}/443 ({DMZ}/443)" in built
    assert f" for outside:{WEB}/{port} to dmz:{DMZ}/443 duration 0:00:00 bytes 1234 " in teardown


def test_outbound_connection_names_the_destination_first():
    built, teardown = _mode2(src=LAN, dst=WEB, port=443)
    assert "Built outbound TCP connection " in built
    assert f" for outside:{WEB}/443 ({WEB}/443) to inside:{LAN}/" in built
    assert f" for outside:{WEB}/443 to inside:{LAN}/" in teardown
    # a DMZ is less trusted than the LAN, so this is outbound too
    assert (
        "Built outbound UDP connection "
        in (udp := _mode2(src=LAN, dst=DMZ, port=53, proto="udp"))[0]
    )
    assert f" for dmz:{DMZ}/53 " in udp[0]


def _number(line: str) -> str:
    return line.split(" connection ")[1].split(" ")[0]


def test_built_and_teardown_share_a_number_and_connections_do_not():
    first = [_number(line) for line in _mode2("a", src=WEB, dst=DMZ, port=443)]
    second = [_number(line) for line in _mode2("b", src=WEB, dst=DMZ, port=443)]
    assert len(first) == 2 and first[0] == first[1] and second[0] == second[1]
    assert first[0] != second[0]


@pytest.mark.parametrize(
    ("proto", "text"),
    [
        ("tcp", rf"Deny tcp src outside:{WEB}/\d+ dst dmz:{DMZ}/22 by access-group "),
        ("udp", rf"Deny udp src outside:{WEB}/\d+ dst dmz:{DMZ}/22 by access-group "),
        ("icmp", rf"Deny icmp src outside:{WEB} dst dmz:{DMZ} \(type 8, code 0\) by access-group "),
    ],
)
def test_blocked_connection_is_one_deny(proto, text):
    (line,) = _mode2(src=WEB, dst=DMZ, port=22, proto=proto, outcome="blocked")
    assert "%ASA-4-106023: " in line and re.search(text, line)
    assert '"outside_access_in" [0x' in line


def test_icmp_side_that_pings_carries_the_identifier():
    built, _ = _mode2(src=LAN, dst=WEB, port=0, proto="icmp")
    assert re.search(
        rf"Built outbound ICMP connection for faddr {WEB}/0 gaddr {LAN}/(\d+) laddr {LAN}/\1 ",
        built,
    )


def test_mode1_attributes_never_change_a_scenario_activity():
    built, _ = _mode2(src=WEB, dst=DMZ, port=4500, proto="udp")
    assert f" to dmz:{DMZ}/4500 " in built  # not the 53 of the profile's `mode1`


def test_an_edge_case_always_shows_in_the_message():
    for event in PROFILE.event_types:
        plain, edged = (
            Engine(PROFILE, random.Random(1), event=event.name, edge_rate=rate)
            for rate in (0.0, 1.0)
        )
        device = lab_device(PROFILE, random.Random(1))
        for _ in range(40):
            activity = synthetic_activity(random.Random(3))
            got = edged.render(device, activity, START)
            if got.edge_case is not None:
                before = plain.render(device, activity, START)
                wanted = {c.value for c in PROFILE.edge_cases if c.field == got.edge_case}
                assert got.line != before.line, (event.name, got.edge_case)
                assert any(str(value) in got.line for value in wanted)
