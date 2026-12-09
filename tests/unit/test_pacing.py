"""Realtime pacing: patterns, the pacer with a fake clock, the EPS report and Ctrl+C."""

from __future__ import annotations

import json
import math
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import InputError, RunInterrupted
from synthlog.pipeline.pacing import CATCHUP, TICK, Pacer, planned_total
from synthlog.pipeline.patterns import Pattern, parse_duration, parse_rate
from synthlog.pipeline.report import eps_report
from synthlog.services import fire as fire_service
from synthlog.services import stream as stream_service

ROOT = Path(__file__).parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "profiles"
PID = "fortinet.fortigate.utm_ips"
T0 = datetime(2026, 11, 30, 6, 0, tzinfo=UTC)
runner = CliRunner()


class FakeClock:
    """Time that only moves when something sleeps (or work takes `cost` seconds per item)."""

    def __init__(self, overshoot: float = 0.0, interrupt_after: int | None = None) -> None:
        self.t = 1000.0
        self.overshoot = overshoot  # a coarse timer: every sleep lasts this much longer
        self.interrupt_after = interrupt_after  # KeyboardInterrupt on the Nth sleep
        self.sleeps = 0

    def monotonic(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps += 1
        if self.interrupt_after is not None and self.sleeps > self.interrupt_after:
            raise KeyboardInterrupt
        self.t += seconds + self.overshoot

    def now(self) -> datetime:
        return T0 + timedelta(seconds=self.t - 1000.0)


def paced(
    pattern: Pattern, *, count=None, duration=None, clock=None, cost=0.0, work=None, tick=TICK
):
    """Run a Pacer over plain integers; returns (pacer, per-batch send times)."""
    clock = clock or FakeClock()
    total = planned_total(pattern, count, duration)
    pacer = Pacer(pattern, total, duration, clock, tick)
    sent_at: list[float] = []

    def handle(_item):
        sent_at.append(clock.t - 1000.0)
        clock.t += cost
        if work:
            work(len(sent_at), clock)

    pacer.run(iter(range(total)), handle)
    return pacer, sent_at


def report(pacer: Pacer, pattern: Pattern, duration=None):
    return eps_report(pacer.recorder, pattern, T0, duration)


# --- parsing and curves ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "eps"),
    [("500/s", 500), ("30000/m", 500), ("3600/h", 1), ("200", 200), ("0.5/s", 0.5), (7, 7)],
)
def test_parse_rate(text, eps):
    assert parse_rate(text) == pytest.approx(eps)


@pytest.mark.parametrize("bad", ["fast", "0/s", "5/day", "-3", ""])
def test_parse_rate_rejects(bad):
    with pytest.raises(ValueError):
        parse_rate(bad)


def test_parse_duration():
    assert parse_duration("30s") == 30
    assert parse_duration("30m") == 1800
    assert parse_duration("2h") == 7200
    assert parse_duration("90") == 90
    for bad in ("soon", "0s", "5x"):
        with pytest.raises(ValueError):
            parse_duration(bad)


def test_steady_curve():
    p = Pattern("steady", 500)
    assert p.rate_at(0) == p.rate_at(1e6) == 500
    assert p.cumulative(10) == 5000 and p.peak_rate == 500


def test_burst_curve():
    p = Pattern("burst", 100)  # 5x for the last 10 s of every 60 s
    assert p.rate_at(0) == 100 and p.rate_at(49.9) == 100
    assert p.rate_at(50) == 500 and p.rate_at(59.9) == 500 and p.rate_at(60) == 100
    assert p.cumulative(60) == 100 * 50 + 500 * 10
    assert p.cumulative(120) == 2 * p.cumulative(60)
    assert p.peak_rate == 500


def test_diurnal_curve_peaks_at_noon_and_averages_to_the_rate():
    noon = Pattern("diurnal", 100, start_tod=12 * 3600)
    assert noon.rate_at(0) == pytest.approx(160)
    midnight = Pattern("diurnal", 100, start_tod=0)
    assert midnight.rate_at(0) == pytest.approx(40)
    assert midnight.cumulative(86_400) == pytest.approx(100 * 86_400)  # the rate is the mean
    assert midnight.peak_rate == pytest.approx(160)


@pytest.mark.parametrize("name", ["steady", "burst", "diurnal"])
def test_cumulative_is_the_integral_of_rate_at(name):
    p = Pattern(name, 50, start_tod=5 * 3600)  # type: ignore[arg-type]
    for t in (0.0, 13.7, 59.9, 61.0, 3600.0):
        step = 0.001
        approx = sum(p.rate_at(t + i * step + step / 2) * step for i in range(200))
        assert p.cumulative(t + 0.2) - p.cumulative(t) == pytest.approx(approx, rel=0.02, abs=1)


def test_time_of_inverts_cumulative():
    p = Pattern("burst", 10)
    for n in (1, 100, 999, 5000):
        t = p.time_of(n, 600)
        assert p.cumulative(t) >= n and p.cumulative(t - 0.01) < n


def test_pattern_rejects_bad_parameters():
    with pytest.raises(ValueError):
        Pattern("burst", 10, burst_length=70)
    with pytest.raises(ValueError):
        Pattern("diurnal", 10, amplitude=1.0)
    with pytest.raises(ValueError):
        Pattern("steady", 0)


def test_planned_total_is_the_smaller_limit():
    p = Pattern("steady", 10)
    assert planned_total(p, 500, 30) == 300  # the duration ends first
    assert planned_total(p, 100, 30) == 100  # the count ends first
    assert planned_total(p, None, 30) == 300
    assert planned_total(p, 100, None) == 100
    with pytest.raises(ValueError):
        planned_total(p, None, None)


# --- the pacer ------------------------------------------------------------------------------


def test_steady_five_minutes_every_window_is_exact():
    p = Pattern("steady", 500)
    pacer, _ = paced(p, duration=300)
    rep = report(pacer, p, 300)
    assert pacer.recorder.sent == 150_000
    assert len(rep["windows"]) == 30
    assert {w["events"] for w in rep["windows"]} == {5000}
    assert rep["summary"]["outside_tolerance"] == 0
    assert rep["summary"]["min_eps"] == rep["summary"]["max_eps"] == 500
    assert rep["lag"]["dropped_events"] == 0 and rep["lag"]["capped_ticks"] == 0
    assert rep["lag"]["max_seconds"] <= TICK + 1e-6


def test_steady_with_a_coarse_timer_stays_within_ten_percent():
    p = Pattern("steady", 500)
    pacer, _ = paced(p, duration=300, clock=FakeClock(overshoot=0.016))  # 16 ms late each sleep
    rep = report(pacer, p, 300)
    assert rep["summary"]["outside_tolerance"] == 0
    assert rep["summary"]["max_deviation_pct"] < 1
    assert pacer.recorder.sent == 150_000


def test_fractions_carry_over_between_ticks():
    p = Pattern("steady", 7)  # 0.7 events per tick
    pacer, _ = paced(p, duration=10)
    assert pacer.recorder.sent == 70
    slow = Pattern("steady", 0.5)  # one event every 2 s
    pacer, sent_at = paced(slow, duration=60)
    assert pacer.recorder.sent == 30
    assert all(abs(b - a - 2.0) < TICK + 1e-6 for a, b in zip(sent_at, sent_at[1:], strict=False))


def test_events_go_out_in_batches_not_one_sleep_each():
    clock = FakeClock()
    p = Pattern("steady", 5000)
    paced(p, duration=10, clock=clock)
    assert clock.sleeps <= 10 / TICK + 2  # about one sleep per tick, not one per event


def test_burst_follows_its_curve_per_window():
    p = Pattern("burst", 100)
    pacer, _ = paced(p, duration=300)
    rep = report(pacer, p, 300)
    eps = [w["eps"] for w in rep["windows"]]
    assert eps[:5] == [100] * 5 and eps[5] == 500  # the burst is the 6th window of a minute
    assert eps == [w["target_eps"] for w in rep["windows"]]
    assert rep["summary"]["outside_tolerance"] == 0


def test_burst_not_aligned_to_windows_stays_within_ten_percent():
    p = Pattern("burst", 200, burst_factor=3, burst_period=45, burst_length=7)
    pacer, _ = paced(p, duration=450, clock=FakeClock(overshoot=0.012))
    rep = report(pacer, p, 450)
    assert rep["summary"]["outside_tolerance"] == 0, rep["windows"]


def test_diurnal_follows_its_curve_per_window():
    p = Pattern("diurnal", 500, start_tod=6 * 3600)  # the steepest part of the climb
    pacer, _ = paced(p, duration=300)
    rep = report(pacer, p, 300)
    targets = [w["target_eps"] for w in rep["windows"]]
    assert targets == sorted(targets) and targets[-1] > targets[0]
    assert rep["summary"]["outside_tolerance"] == 0


def test_diurnal_over_a_whole_day():
    p = Pattern("diurnal", 20, start_tod=0)
    pacer, _ = paced(p, duration=86_400, tick=1.0)
    rep = report(pacer, p, 86_400)
    assert pacer.recorder.sent == 1_728_000
    assert rep["summary"]["outside_tolerance"] == 0
    assert rep["summary"]["min_eps"] < 8.5 and rep["summary"]["max_eps"] > 31  # 0.4x to 1.6x


def test_count_and_duration_stop_at_the_first_limit():
    p = Pattern("steady", 100)
    pacer, _ = paced(p, count=250, duration=60)
    assert pacer.recorder.sent == 250 and pacer.recorder.elapsed < 3.0
    pacer, _ = paced(p, count=100_000, duration=5)
    assert pacer.recorder.sent == 500 and pacer.recorder.dropped == 0
    pacer, _ = paced(p, count=300)  # count alone: paced, then it ends
    assert pacer.recorder.sent == 300 and 2.9 <= pacer.recorder.elapsed <= 3.2


def test_a_stalled_sink_catches_up_within_the_cap():
    p = Pattern("steady", 1000)
    clock = FakeClock()

    def stall(n, clk):
        if n == 5000:  # the sink blocks for 3 seconds once
            clk.t += 3.0

    pacer, sent_at = paced(p, duration=60, clock=clock, work=stall)
    rec = pacer.recorder
    per_tick = max(sum(1 for t in sent_at if abs(t - tick) < 1e-6) for tick in set(sent_at))
    assert per_tick <= math.ceil(CATCHUP * p.peak_rate * TICK)  # never an unbounded burst
    assert rec.capped_ticks > 0
    assert 2.5 < rec.max_lag < 3.5
    assert rec.sent == 60_000 and rec.dropped == 0  # it caught up before the duration ended
    rep = report(pacer, p, 60)
    assert rep["lag"]["max_seconds"] == round(rec.max_lag, 4)


def test_a_sink_too_slow_to_keep_up_drops_what_the_duration_cuts_off():
    p = Pattern("steady", 1000)
    pacer, _ = paced(p, duration=10, cost=0.0015)  # 1.5 ms per event: 666 EPS at best
    rec = pacer.recorder
    assert rec.dropped > 0 and rec.sent + rec.dropped == 10_000
    assert rec.max_lag > 1.0


def test_partial_last_window_is_marked_and_left_out_of_the_summary():
    p = Pattern("steady", 100)
    pacer, _ = paced(p, duration=25)
    rep = report(pacer, p, 25)
    assert [w["partial"] for w in rep["windows"]] == [False, False, True]
    assert rep["windows"][2]["events"] == 500 and rep["windows"][2]["eps"] == 100
    assert rep["summary"]["complete_windows"] == 2
    short = report(*paced(p, duration=4)[:1], p, 4)
    assert short["summary"]["complete_windows"] == 0 and short["summary"]["mean_eps"] is None


def test_windows_outside_the_tolerance_are_counted():
    p = Pattern("steady", 100)
    pacer, _ = paced(p, duration=30)
    pacer.recorder.windows[1] = 700  # a stalled window, 30% under target
    rep = report(pacer, p, 30)
    assert rep["summary"]["outside_tolerance"] == 1
    assert rep["windows"][1]["deviation_pct"] == -30.0


def test_interrupt_propagates_and_keeps_the_counts():
    clock = FakeClock(interrupt_after=20)
    pacer = Pacer(Pattern("steady", 100), 10_000, None, clock)
    with pytest.raises(KeyboardInterrupt):
        pacer.run(iter(range(10_000)), lambda _: None)
    assert 0 < pacer.recorder.sent < 10_000 and pacer.recorder.elapsed > 0


# --- services -------------------------------------------------------------------------------


@pytest.fixture
def library(tmp_path, synthlog_home) -> Path:
    lib = tmp_path / "lib"
    target = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    shutil.copy(FIXTURES / "fortinet" / "fortigate" / "utm_ips.yaml", target)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


def run_json(result) -> dict:
    return json.loads((Path(result.run_dir) / "run.json").read_text(encoding="utf-8"))


def test_realtime_fire_stamps_events_with_send_time_and_records_windows(library, tmp_path):
    clock = FakeClock()
    out = tmp_path / "out"
    result = fire_service.fire(
        PID, rate="50/s", duration="30s", seed=3, out=f"file:{out}", allow_draft=True, clock=clock
    )
    assert result.events == 1500 and not result.interrupted
    lines = (out / "fgt-lab-01.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1500
    assert "time=06:00:00" in lines[0] and "time=06:00:30" in lines[-1]  # fake wall clock
    record = run_json(result)
    assert record["timing"]["mode"] == "realtime" and record["timing"]["planned_events"] == 1500
    assert [w["events"] for w in record["eps"]["windows"]] == [500, 500, 500]
    assert record["eps"]["windows"][0]["start"] == "2026-11-30T06:00:00Z"
    assert record["eps"]["summary"]["outside_tolerance"] == 0
    assert record["interrupted"] is False and record["lag"]["dropped_events"] == 0
    assert result.pacing["mean_eps"] == 50


def test_realtime_pattern_params_are_recorded(library, tmp_path):
    result = fire_service.fire(
        PID,
        rate="20/s",
        pattern="burst",
        duration="60s",
        out=f"file:{tmp_path / 'o'}",
        allow_draft=True,
        clock=FakeClock(),
    )
    timing = run_json(result)["timing"]
    assert timing["pattern"] == "burst" and timing["burst_factor"] == 5.0
    assert result.events == 20 * 50 + 100 * 10


def test_backfill_runs_have_no_windows(library, tmp_path):
    result = fire_service.fire(PID, count=10, out=f"file:{tmp_path / 'o'}", allow_draft=True)
    record = run_json(result)
    assert record["timing"]["mode"] == "backfill" and "eps" not in record
    assert record["interrupted"] is False


def test_realtime_same_seed_and_clock_give_the_same_lines(library, tmp_path):
    """Timestamps are the send time, so with the same (fake) clock the output repeats."""
    a, b = tmp_path / "a", tmp_path / "b"
    for out in (a, b):
        fire_service.fire(
            PID, rate="10/s", count=20, seed=5, out=f"file:{out}", allow_draft=True,
            clock=FakeClock(),
        )  # fmt: skip
    assert (a / "fgt-lab-01.log").read_bytes() == (b / "fgt-lab-01.log").read_bytes()


@pytest.mark.parametrize(
    ("kwargs", "text"),
    [
        ({"duration": "10s"}, "need --rate"),
        ({"pattern": "burst", "count": 5}, "need --rate"),
        ({}, "give --count"),
        ({"rate": "10/s"}, "needs --count or --duration"),
        ({"rate": "10/s", "count": 5, "start": "2026-01-01T00:00:00Z"}, "--start does not apply"),
        ({"rate": "10/s", "count": 5, "pattern": "wavy"}, "unknown --pattern"),
        ({"rate": "fast", "count": 5}, "invalid rate"),
        ({"rate": "10/s", "duration": "soon"}, "invalid duration"),
        ({"rate": "1/h", "duration": "10s"}, "less than one event"),
    ],
)
def test_option_combinations_are_input_errors(library, kwargs, text):
    with pytest.raises(InputError, match=text):
        fire_service.fire(PID, allow_draft=True, clock=FakeClock(), **kwargs)


def test_ctrl_c_flushes_writes_run_json_and_exits_130(library, tmp_path):
    out = tmp_path / "o"
    clock = FakeClock(interrupt_after=25)
    with pytest.raises(RunInterrupted) as caught:
        fire_service.fire(
            PID, rate="100/s", duration="60s", out=f"file:{out}", allow_draft=True, clock=clock
        )
    assert caught.value.exit_code == 130
    data = caught.value.data
    assert data["interrupted"] is True and 0 < data["events"] < 6000
    record = run_json(type("R", (), {"run_dir": data["run_dir"]}))
    assert record["interrupted"] is True and record["counts"]["total"] == data["events"]
    assert len((out / "fgt-lab-01.log").read_text(encoding="utf-8").splitlines()) == data["events"]


def test_cli_ctrl_c_exit_code_and_message(library, tmp_path, monkeypatch):
    def interrupt(_seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr("synthlog.pipeline.pacing.time.sleep", interrupt)
    result = runner.invoke(
        app,
        ["fire", PID, "--allow-draft", "--rate", "100/s", "--duration", "5m",
         "--out", f"file:{tmp_path / 'o'}", "--json"],
    )  # fmt: skip
    assert result.exit_code == 130
    envelope = json.loads(result.stdout)
    assert envelope["ok"] is False and envelope["data"]["interrupted"] is True


def test_cli_dry_run_shows_the_realtime_plan(library):
    result = runner.invoke(
        app, ["fire", PID, "--allow-draft", "--rate", "200/s", "--duration", "30s", "--dry-run"]
    )
    assert result.exit_code == 0, result.stderr
    assert "realtime: 200 events/s, pattern steady, at most 30s; 6000 event(s)" in result.stdout


def test_cli_without_count_or_rate_exits_2(library):
    result = runner.invoke(app, ["fire", PID, "--allow-draft"])
    assert result.exit_code == 2 and "--count" in result.stderr


# --- streams --------------------------------------------------------------------------------


STREAM = {
    "id": "paced",
    "sources": [{"profile": PID, "device": "fgt-a", "weight": 1}],
    "rate": "40/s",
    "pattern": "steady",
    "duration": "20s",
}


@pytest.fixture
def workspace(library, tmp_path) -> Path:
    folder = tmp_path / "ws"
    shutil.copytree(ROOT / "examples" / "workspaces" / "examplecorp", folder)
    return folder


def write_stream(workspace: Path, data: dict) -> None:
    path = workspace / "streams" / f"{data['id']}.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def test_stream_with_rate_pattern_and_duration_runs_in_realtime(workspace, tmp_path):
    write_stream(workspace, STREAM)
    result = stream_service.fire_stream(
        "paced", out=f"file:{tmp_path / 'o'}", allow_draft=True, workspace=str(workspace),
        clock=FakeClock(),
    )  # fmt: skip
    assert result.events == 800
    record = run_json(result)
    assert record["timing"]["rate"] == "40/s" and record["timing"]["duration_seconds"] == 20
    assert [w["events"] for w in record["eps"]["windows"]] == [400, 400]


def test_stream_cli_overrides_and_count_limit(workspace, tmp_path):
    write_stream(workspace, STREAM)
    result = stream_service.fire_stream(
        "paced", count=100, rate="10/s", out=f"file:{tmp_path / 'o'}", allow_draft=True,
        workspace=str(workspace), clock=FakeClock(),
    )  # fmt: skip
    assert result.events == 100  # --count ends before the stream's 20 s


def test_stream_ctrl_c_writes_run_json(workspace, tmp_path):
    write_stream(workspace, STREAM)
    with pytest.raises(RunInterrupted) as caught:
        stream_service.fire_stream(
            "paced", out=f"file:{tmp_path / 'o'}", allow_draft=True, workspace=str(workspace),
            clock=FakeClock(interrupt_after=10),
        )  # fmt: skip
    assert caught.value.exit_code == 130 and caught.value.data["interrupted"] is True


def test_stream_duration_or_pattern_without_rate_is_invalid(workspace):
    bad = {k: v for k, v in STREAM.items() if k != "rate"} | {"id": "norate"}
    write_stream(workspace, bad)
    result = runner.invoke(
        app, ["-w", str(workspace), "fire", "--stream", "norate", "--allow-draft", "-n", "1"]
    )
    assert result.exit_code == 1 and "need a rate" in result.stderr


def test_stream_with_a_bad_rate_is_invalid(workspace):
    write_stream(workspace, {**STREAM, "id": "badrate", "rate": "fast"})
    result = runner.invoke(
        app, ["-w", str(workspace), "fire", "--stream", "badrate", "--allow-draft", "-n", "1"]
    )
    assert result.exit_code == 1 and "invalid rate" in result.stderr


def test_realtime_example_stream_matches_spec_and_the_backfill_one():
    from synthlog.models.stream import Stream

    streams = ROOT / "examples" / "workspaces" / "examplecorp" / "streams"
    paced_stream = Stream.model_validate(
        yaml.safe_load((streams / "dc-firewalls-realtime.yaml").read_text(encoding="utf-8"))
    )
    plain = Stream.model_validate(
        yaml.safe_load((streams / "dc-firewalls.yaml").read_text(encoding="utf-8"))
    )
    assert (paced_stream.rate, paced_stream.pattern, paced_stream.duration) == (
        "500/s",
        "steady",
        "30m",
    )
    assert paced_stream.sources == plain.sources
    assert plain.rate is None and plain.duration is None
