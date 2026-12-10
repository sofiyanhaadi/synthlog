"""Background noise (SPEC 4.4.5, plan Task 25): rates, entities, routing and labels."""

from __future__ import annotations

import json
import random
import shutil
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.models.environment import EnvironmentFile
from synthlog.pipeline.patterns import Pattern
from synthlog.scenario.activity import AuthLogon, NetConnection
from synthlog.scenario.background import (
    WARN_EVENTS,
    arrival_offsets,
    build_background,
    expected_events,
    offset_minutes,
    pattern_for,
    preview_background,
)
from synthlog.scenario.router import Router
from synthlog.scenario.schema import Scenario
from synthlog.services.environment import load_environment
from synthlog.services.scenario import load_scenario

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
RUN_ID = "log4shell-dmz-20261130T070000Z"
JAKARTA = 7 * 60
runner = CliRunner()

ENV: dict[str, Any] = {
    "id": "mini",
    "org": {"name": "Mini", "ad_domain": "MINI", "timezone": "Asia/Jakarta"},
    "segments": [
        {"name": "internet", "cidr": "203.0.113.0/29", "external": True},
        {"name": "lan", "cidr": "10.20.0.0/24"},
        {"name": "empty", "cidr": "10.99.0.0/24"},
    ],
    "users": [{"name": "alice"}, {"name": "bob"}],
    "hosts": [
        {"name": "wks1", "ip": "10.20.0.5", "role": "workstation", "owner": "alice"},
        {"name": "wks2", "ip": "10.20.0.6", "role": "workstation"},
    ],
    "devices": [
        {
            "id": "fw",
            "profile_family": "fortinet.fortigate",
            "inline": True,
            "interfaces": {"p1": {"segment": "internet"}, "p2": {"segment": "lan"}},
        }
    ],
}


def scenario_of(background: list[dict[str, Any]], **extra: Any) -> Scenario:
    return Scenario.model_validate(
        {
            "id": "t",
            "environment": "mini",
            "start": "2026-11-30T07:00:00Z",
            "duration": "2h",
            "seed": 5,
            "background": background,
            **extra,
        }
    )


NET = {"activity": "net.connection", "from": "segment:lan", "to": "segment:internet"}
LOGON = {"activity": "auth.logon", "hosts": "role:workstation"}


def plan_of(scenario: Scenario, seed: int = 5, env: dict[str, Any] | None = None):
    environment = EnvironmentFile.model_validate(env or ENV)
    return build_background(scenario, environment, Router(environment, []), seed, JAKARTA)


# -- rates -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rate", "pattern", "duration"),
    [
        ("20/min", "steady", "2h"),
        ("2/min", "steady", "2h"),
        ("2/min", "diurnal", "2h"),
        ("90/h", "diurnal", "6h"),
        ("1/s", "steady", "10m"),
        ("0.5/s", "diurnal", "1d"),
    ],
)
def test_count_is_the_integral_of_the_rate_within_ten_percent(rate, pattern, duration):
    scenario = scenario_of([{**LOGON, "rate": rate, "pattern": pattern}], duration=duration)
    item = scenario.background[0]
    expected = expected_events(item, scenario, JAKARTA)
    plan = plan_of(scenario)
    events = plan.summary[0]["events"]
    assert abs(events - expected) <= max(1.0, 0.1 * expected)
    assert len(plan.items) == events
    measured = plan.summary[0]["measured_rate_per_second"]
    assert measured == pytest.approx(events / scenario.duration_seconds, rel=1e-3)


def test_steady_expected_is_rate_times_duration():
    scenario = scenario_of([{**LOGON, "rate": "2/min"}])
    assert expected_events(scenario.background[0], scenario, JAKARTA) == pytest.approx(240.0)
    assert plan_of(scenario).summary[0]["events"] in (239, 240, 241)


def test_example_scenario_items_are_within_ten_percent_of_the_rate():
    scenario = load_scenario(EXAMPLE / "scenarios" / "log4shell-dmz.yaml")
    env = load_environment(scenario.environment, EXAMPLE)
    plan = build_background(scenario, env, Router(env, []), scenario.seed, JAKARTA)
    assert [e["events"] for e in plan.summary][1] in range(216, 265)
    for entry in plan.summary:
        requested = entry["rate_per_second"] * scenario.duration_seconds
        assert abs(entry["events"] - requested) <= 0.1 * requested
        assert entry["events"] == len([i for i in plan.items if i.index == entry["item"]])


def test_times_are_whole_milliseconds_inside_the_window_and_in_order():
    scenario = scenario_of([{**NET, "rate": "20/min"}])
    plan = plan_of(scenario)
    start, end = scenario.start, scenario.start + scenario.duration_delta
    times = [i.time for i in plan.items]
    assert times == sorted(times)
    assert all(start <= t < end for t in times)
    assert all(t.microsecond % 1000 == 0 for t in times)


def test_diurnal_peaks_at_13_local_and_dips_twelve_hours_later():
    scenario = scenario_of([{**LOGON, "rate": "10/min", "pattern": "diurnal"}], duration="1d")
    scenario = scenario.model_copy(update={"start": datetime(2026, 11, 30, 0, 0, tzinfo=UTC)})
    plan = plan_of(scenario)
    per_hour = [0] * 24
    for item in plan.items:
        per_hour[int((item.time - scenario.start).total_seconds() // 3600)] += 1
    # 13:00 in Jakarta is 06:00 UTC, the edge between the hour bins 5 and 6; the dip is 18:00
    assert per_hour.index(max(per_hour)) in (5, 6)
    assert per_hour.index(min(per_hour)) in (17, 18)
    assert max(per_hour) > 2.5 * min(per_hour)
    assert abs(sum(per_hour) - 14400) <= 1440


def test_diurnal_peak_follows_the_time_zone_of_the_environment():
    scenario = scenario_of([{**LOGON, "rate": "1/min", "pattern": "diurnal"}])
    pattern = pattern_for(scenario.background[0], scenario.start, offset_minutes("-0500"))
    assert pattern.peak_hour == pytest.approx(18.0)  # 13:00 at UTC-5
    assert offset_minutes("+0530") == 330
    utc = pattern_for(scenario.background[0], scenario.start, 0)
    assert utc.peak_hour == pytest.approx(13.0)


def test_arrivals_are_stratified_one_per_unit_of_the_cumulative_curve():
    pattern = Pattern("diurnal", base=0.05, peak_hour=6.0, start_tod=7 * 3600.0)
    offsets = arrival_offsets(pattern, 7200.0, random.Random("x"))
    for k, offset in enumerate(offsets):
        assert k <= pattern.cumulative(offset + 0.001) < k + 1 + 1e-6


# -- determinism and independence ---------------------------------------------------------


def key(plan) -> list[tuple]:
    return [(i.time, i.index, i.occurrence, repr(i.activity)) for i in plan.items]


def test_same_seed_same_background_other_seed_different():
    scenario = scenario_of([{**NET, "rate": "5/min"}, {**LOGON, "rate": "1/min"}])
    assert key(plan_of(scenario)) == key(plan_of(scenario))
    assert key(plan_of(scenario, seed=6)) != key(plan_of(scenario))


def test_steps_do_not_change_the_background_of_the_same_items():
    background = [{**NET, "rate": "5/min"}, {**LOGON, "rate": "1/min"}]
    bare = plan_of(scenario_of(background))
    step = {
        "id": "s1",
        "at": "+00:10:00",
        "activities": [{"type": "auth.logon", "host": "wks1", "user": "alice", "count": 3}],
    }
    with_steps = plan_of(scenario_of(background, steps=[step]))
    assert key(bare) == key(with_steps)


def test_each_item_has_its_own_generator():
    base = [{**NET, "rate": "5/min"}, {**LOGON, "rate": "1/min"}]
    other = [{**NET, "rate": "9/min"}, {**LOGON, "rate": "1/min"}]
    first, second = plan_of(scenario_of(base)), plan_of(scenario_of(other))
    logon = lambda plan: [  # noqa: E731
        (i.time, i.occurrence, repr(i.activity)) for i in plan.items if i.index == 1
    ]
    assert logon(first) == logon(second)  # item 1 does not depend on item 0
    assert len([i for i in second.items if i.index == 0]) > len(
        [i for i in first.items if i.index == 0]
    )


# -- entities ---------------------------------------------------------------------------------


def test_connections_use_environment_segments_and_hosts():
    plan = plan_of(scenario_of([{**NET, "rate": "30/min"}]))
    lan, internet = ip_network("10.20.0.0/24"), ip_network("203.0.113.0/29")
    assert plan.items
    for item in plan.items:
        activity = item.activity
        assert isinstance(activity, NetConnection)
        assert activity.src.host in ("wks1", "wks2")  # hosts of the lan segment
        dst = ip_address(str(activity.dst.ip))
        assert dst in internet
        assert dst not in (internet.network_address, internet.broadcast_address)
        assert activity.port in (80, 443) and activity.outcome == "allowed"
    assert {i.activity.src.host for i in plan.items} == {"wks1", "wks2"}
    assert sum(i.activity.port == 443 for i in plan.items) > 0.6 * len(plan.items)
    assert lan  # the lan cidr holds the hosts


def test_a_segment_without_hosts_gives_addresses_of_its_cidr():
    item = {"activity": "net.connection", "from": "segment:empty", "to": "segment:lan"}
    plan = plan_of(scenario_of([{**item, "rate": "10/min"}]))
    empty, lan = ip_network("10.99.0.0/24"), ip_network("10.20.0.0/24")
    for i in plan.items:
        src, dst = i.activity.src, i.activity.dst
        assert src.host is None and ip_address(str(src.ip)) in empty
        assert ip_address(str(dst.ip)) in lan
        assert ip_address(str(src.ip)) not in (empty.network_address, empty.broadcast_address)


def test_addresses_of_steps_and_red_herrings_are_never_drawn():
    # the internet segment is a /29: six usable addresses, five of them used by the scenario
    used = [f"203.0.113.{n}" for n in (1, 2, 3, 4, 5)]
    steps = [
        {
            "id": f"s{n}",
            "at": "+00:01:00",
            "activities": [{"type": "net.connection", "src": ip, "dst": "host:wks1", "port": 445}],
        }
        for n, ip in enumerate(used)
    ]
    herring = {
        "id": "rh",
        "at": "+00:02:00",
        "note": "n",
        "activities": [{"type": "auth.logon", "host": "wks1", "user": "alice"}],
    }
    scenario = scenario_of(
        [{**NET, "rate": "60/min"}], steps=steps, red_herrings=[herring], duration="4h"
    )
    plan = plan_of(scenario)
    drawn = {str(i.activity.dst.ip) for i in plan.items}
    assert len(plan.items) > 100
    assert drawn == {"203.0.113.6"}  # the only usable address left
    assert not drawn & set(used)


def test_a_host_named_in_a_step_keeps_its_address_out_of_the_noise():
    env = {**ENV, "hosts": [*ENV["hosts"], {"name": "srv", "ip": "10.20.0.9", "role": "srv"}]}
    step = {
        "id": "s",
        "at": "+00:01:00",
        "activities": [{"type": "net.connection", "src": "203.0.113.2", "dst": "srv", "port": 1}],
    }
    item = {"activity": "net.connection", "from": "segment:empty", "to": "segment:lan"}
    plan = plan_of(scenario_of([{**item, "rate": "200/min"}], steps=[step], duration="4h"), env=env)
    assert "10.20.0.9" not in {str(i.activity.dst.ip) for i in plan.items}


def test_logons_use_hosts_of_the_role_their_owner_or_an_environment_user():
    plan = plan_of(scenario_of([{**LOGON, "rate": "30/min"}]))
    assert plan.items
    owners = {"wks1": "alice"}
    seen_types = set()
    for item in plan.items:
        activity = item.activity
        assert isinstance(activity, AuthLogon)
        assert activity.host in ("wks1", "wks2")
        assert activity.outcome == "success" and activity.source_ip is None
        if activity.host in owners:
            assert activity.user == owners[activity.host]
        else:
            assert activity.user in ("alice", "bob")
        seen_types.add(activity.logon_type)
    assert seen_types == {2, 3}
    assert sum(i.activity.logon_type == 2 for i in plan.items) > 0.6 * len(plan.items)


def test_a_host_without_owner_and_no_users_skips_the_item_with_a_warning():
    env = {**ENV, "users": []}
    plan = plan_of(scenario_of([{**LOGON, "rate": "5/min"}]), env=env)
    assert plan.items == [] and plan.skipped == 1
    assert any("no owner" in w for w in plan.warnings)


def test_unsupported_activity_is_skipped_with_a_warning():
    item = {"activity": "host.process", "hosts": "role:workstation", "rate": "5/min"}
    plan = plan_of(scenario_of([item, {**LOGON, "rate": "1/min"}]))
    assert plan.skipped == 1 and plan.summary[0]["skipped"] and plan.summary[0]["events"] == 0
    assert any("background.0: host.process is not generated" in w for w in plan.warnings)
    assert plan.summary[1]["events"] > 0


def test_large_volume_warns_but_is_not_refused():
    scenario = scenario_of([{**LOGON, "rate": "50/s"}], duration="1d")
    assert 50 * 86400 > WARN_EVENTS
    environment = EnvironmentFile.model_validate(ENV)
    preview = preview_background(scenario, environment, Router(environment, []), JAKARTA)
    assert any("4,320,000" in w and "background:" in w for w in preview.warnings)
    assert preview.rows[0]["expected_events"] == 4_320_000


# -- through a run ---------------------------------------------------------------------------


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    folder = tmp_path / "ws"
    shutil.copytree(EXAMPLE, folder, ignore=shutil.ignore_patterns("runs"))
    return folder


def run_example(ws: Path, *args: str) -> list[dict[str, Any]]:
    result = runner.invoke(app, ["--workspace", str(ws), "run", "log4shell-dmz", *args])
    assert result.exit_code == 0, result.output
    path = ws / "runs" / RUN_ID / "manifest.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_background_lines_are_labelled_routed_and_sorted_with_the_steps(ws):
    manifest = run_example(ws)
    background = [m for m in manifest if m["label"] == "background"]
    assert {m["step"] for m in background} == {None}
    assert {m["mitre"] == [] and m["expect"] == [] for m in background} == {True}
    nets = [m for m in background if m["activity"] == "net.connection"]
    logons = [m for m in background if m["activity"] == "auth.logon"]
    assert len(nets) == 2400 and len(logons) == 240
    # the user_lan -> internet traffic is recorded by the FortiGate (the only device on both
    # segments) as traffic; the PA-3220 (internet, dmz) does not see it
    assert {(m["device"], m["profile"]) for m in nets} == {
        ("fgt-dc-01", "fortinet.fortigate.traffic")
    }
    assert {(m["device"], m["profile"], m["outcome"]) for m in logons} == {
        ("FIN-LT-0231.windows_security", "microsoft.windows.security", "success")
    }
    assert {m["event_type"] for m in logons} == {"logon_success"} or all(
        "logon" in m["event_type"] for m in logons
    )
    # steps keep their labels and expect; the ids follow the merged order
    assert [m["id"] for m in manifest] == [f"evt-{i:06d}" for i in range(1, len(manifest) + 1)]
    stamps = [m["timestamp"] for m in manifest]
    assert stamps == sorted(stamps)
    assert {m["label"] for m in manifest} == {"attack", "benign", "background"}
    macro = [m for m in manifest if m["step"] == "s2-macro-powershell"]
    assert len(macro) == 2 and all(m["expect"] and m["label"] == "attack" for m in macro)


def test_background_never_uses_the_attacker_address(ws):
    manifest = run_example(ws)
    log = (ws / "runs" / RUN_ID / "logs" / "fgt-dc-01.log").read_text(encoding="utf-8")
    lines = [ln for ln in log.splitlines() if "203.0.113.77" in ln]
    assert len(lines) == 1  # the exploit step's own line only
    assert sum(1 for m in manifest if m["step"] == "s1-exploit") == 2


def test_run_json_reports_measured_rates_and_no_background_warning(ws):
    run_example(ws)
    record = json.loads((ws / "runs" / RUN_ID / "run.json").read_text(encoding="utf-8"))
    block = record["background"]
    assert block["events"] == 2640
    first, second = block["items"]
    assert (first["item"], first["activity"], first["pattern"], first["rate"]) == (
        0,
        "net.connection",
        "steady",
        "20/min",
    )
    assert first["rate_per_second"] == pytest.approx(20 / 60)
    assert first["events"] == 2400
    assert first["measured_rate_per_second"] == pytest.approx(20 / 60, rel=0.1)
    assert second["measured_rate_per_second"] == pytest.approx(2 / 60, rel=0.1)
    assert record["counts"]["by_label"] == {"attack": 4, "background": 2640, "benign": 3}
    assert record["counts"]["by_step"] == {"s1-exploit": 2, "s2-macro-powershell": 2, "rh-1": 3}
    assert not any(w.startswith("background") for w in record["warnings"])


def test_run_warns_about_a_skipped_background_item(ws):
    path = ws / "scenarios" / "log4shell-dmz.yaml"
    text = path.read_text(encoding="utf-8").replace(
        "  - {activity: auth.logon, hosts",
        '  - {activity: host.process, hosts: "role:workstation", rate: 1/min}\n'
        "  - {activity: auth.logon, hosts",
    )
    path.write_text(text, encoding="utf-8")
    result = runner.invoke(app, ["--workspace", str(ws), "run", "log4shell-dmz"])
    assert result.exit_code == 0, result.output
    assert "warning: background.1: host.process is not generated as background" in result.output


def test_scenario_check_shows_background_routing_and_warns_on_volume(ws):
    path = ws / "scenarios" / "log4shell-dmz.yaml"
    result = runner.invoke(app, ["--workspace", str(ws), "scenario", "check", str(path), "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)["data"]
    assert data["warnings"] == []
    rows = data["background"]
    assert [(r["activity"], r["expected_events"]) for r in rows] == [
        ("net.connection", 2400),
        ("auth.logon", 240),
    ]
    assert rows[0]["observers"] == ["fgt-dc-01 (fortinet.fortigate.traffic)"]
    text = path.read_text(encoding="utf-8").replace("rate: 20/min", "rate: 50/s")
    text = text.replace("duration: 2h", "duration: 1d")
    path.write_text(text, encoding="utf-8")
    result = runner.invoke(app, ["--workspace", str(ws), "scenario", "check", str(path)])
    assert result.exit_code == 0, result.output
    assert "warning: background: about 4,322,880 events" in result.output
    assert "about 4320000 events" in result.output


def test_pattern_is_validated():
    with pytest.raises(ValueError):
        scenario_of([{**NET, "rate": "1/s", "pattern": "burst"}])
    assert scenario_of([{**NET, "rate": "1/s"}]).background[0].pattern == "steady"
    assert timedelta(hours=2) == scenario_of([]).duration_delta
