"""`synthlog run --mode realtime` (SC #14, plan Task 26): the time mapping, `--speed`, the
schedule pacer with a fake clock, lateness, a real UDP listener and Ctrl+C."""

from __future__ import annotations

import json
import shutil
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import InputError
from synthlog.pipeline.pacing import LatenessRecorder, SchedulePacer
from synthlog.scenario.realtime import (
    MAX_SPEED,
    Schedule,
    parse_speed,
    round_up_second,
)

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
runner = CliRunner()

SCENARIO = """\
id: rt-small
environment: examplecorp
start: 2026-11-30T07:00:00Z
duration: 15s
seed: 5
background:
  - {activity: net.connection, from: "segment:user_lan", to: "segment:internet", rate: 30/min}
steps:
  - id: s1-exploit
    at: "+00:00:01"
    mitre: [T1190]
    activities:
      - type: net.exploit
        src: 203.0.113.77
        dst: "host:portal"
        port: 80
        cve: CVE-2021-44228
        url: /api/v1/login
        user_agent: "placeholder"
        outcome: detected
        count: 2
  - id: s2-logon
    at: "+00:00:08"
    activities:
      - {type: auth.logon, host: FIN-LT-0231, user: finance.user01, outcome: failure, count: 2}
"""


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    folder = tmp_path / "ws"
    shutil.copytree(EXAMPLE, folder, ignore=shutil.ignore_patterns("runs"))
    (folder / "scenarios" / "rt-small.yaml").write_text(SCENARIO, encoding="utf-8")
    return folder


def run_cli(ws: Path, *args: str) -> Any:
    return runner.invoke(app, ["--workspace", str(ws), "run", "rt-small", "--allow-draft", *args])


def only_bundle(ws: Path) -> Path:
    folders = list((ws / "runs").iterdir())
    assert len(folders) == 1
    return folders[0]


def read_manifest(bundle: Path) -> list[dict[str, Any]]:
    text = (bundle / "manifest.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


def read_run(bundle: Path) -> dict[str, Any]:
    return json.loads((bundle / "run.json").read_text(encoding="utf-8"))


def stamp(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


# -- speed ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "value"),
    [("10x", 10.0), ("1x", 1.0), ("0.5x", 0.5), ("2", 2.0), (" 4X ", 4.0), (".5", 0.5),
     ("1000x", MAX_SPEED)],
)  # fmt: skip
def test_speed_formats(text, value):
    assert parse_speed(text) == value


@pytest.mark.parametrize("text", ["0x", "0", "-1x", "fast", "", "x", "10xx", "1001x", "1e3"])
def test_bad_speeds_are_input_errors(text):
    with pytest.raises(InputError):
        parse_speed(text)


def test_speed_with_backfill_is_an_input_error(ws):
    result = run_cli(ws, "--speed", "10x")
    assert result.exit_code == 2
    assert "--speed only applies to --mode realtime" in result.output
    assert not (ws / "runs").exists()


def test_bad_speed_exits_2_and_writes_nothing(ws):
    result = run_cli(ws, "--mode", "realtime", "--speed", "0x")
    assert result.exit_code == 2
    assert not (ws / "runs").exists()


# -- the schedule -----------------------------------------------------------------------


def test_t0_is_rounded_up_to_a_whole_second():
    assert round_up_second(datetime(2026, 1, 1, 0, 0, 5, 1, tzinfo=UTC)) == datetime(
        2026, 1, 1, 0, 0, 6, tzinfo=UTC
    )
    whole = datetime(2026, 1, 1, 0, 0, 5, tzinfo=UTC)
    assert round_up_second(whole) == whole


def test_a_schedule_starts_after_a_lead_on_a_whole_second():
    origin = datetime(2026, 11, 30, 7, tzinfo=UTC)
    now = datetime(2030, 5, 5, 12, 0, 0, 250_000, tzinfo=UTC)
    schedule = Schedule.starting(now, origin, 10.0)
    assert schedule.t0 == datetime(2030, 5, 5, 12, 0, 2, tzinfo=UTC)
    assert schedule.t0.microsecond == 0 and schedule.t0 - now >= timedelta(seconds=1)


def test_scenario_times_compress_by_speed_from_t0():
    origin = datetime(2026, 11, 30, 7, tzinfo=UTC)
    t0 = datetime(2030, 5, 5, 12, tzinfo=UTC)
    fast = Schedule(t0, origin, 10.0)
    assert fast.wall(origin) == t0
    assert fast.wall(origin + timedelta(minutes=10)) == t0 + timedelta(seconds=60)
    assert fast.wall(origin + timedelta(seconds=1)) == t0 + timedelta(milliseconds=100)
    slow = Schedule(t0, origin, 0.5)
    assert slow.wall(origin + timedelta(seconds=3)) == t0 + timedelta(seconds=6)
    # and back: the scenario time that plays at a wall time
    assert fast.scenario(t0 + timedelta(seconds=60)) == origin + timedelta(minutes=10)
    assert fast.scenario(t0 - timedelta(seconds=5)) == origin


# -- SchedulePacer with a fake clock -----------------------------------------------------

T0 = datetime(2030, 5, 5, 12, tzinfo=UTC)


class FakeClock:
    """Wall time and monotonic time that only move when something sleeps or `work` runs."""

    def __init__(self, interrupt_after_sleeps: int | None = None) -> None:
        self.t = 0.0
        self.sleeps: list[float] = []
        self.interrupt_after_sleeps = interrupt_after_sleeps

    def monotonic(self) -> float:
        return self.t

    def now(self) -> datetime:
        return T0 + timedelta(seconds=self.t)

    def sleep(self, seconds: float) -> None:
        if (
            self.interrupt_after_sleeps is not None
            and len(self.sleeps) >= self.interrupt_after_sleeps
        ):
            raise KeyboardInterrupt
        self.sleeps.append(seconds)
        self.t += seconds

    def work(self, seconds: float) -> None:
        self.t += seconds


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def test_pacer_sends_due_items_as_one_batch_per_tick_and_never_sleeps_per_item():
    clock = FakeClock()
    times = [0.0, 0.0, 0.01, 0.02, 0.05, 0.31, 0.31, 0.32]
    sent: list[tuple[int, float]] = []
    flushes: list[int] = []

    def handle(i: int) -> None:
        sent.append((i, clock.t))

    pacer = SchedulePacer(clock, tick=0.1)
    pacer.run(
        list(range(len(times))), lambda i: at(times[i]), handle, lambda: flushes.append(len(sent))
    )
    # batches: items 0-1 at t=0, 2-4 at the next tick, 5-7 at t=0.4 (the tick after 0.31)
    assert [s[0] for s in sent] == list(range(8))
    assert [t for _i, t in sent] == pytest.approx([0, 0, 0.1, 0.1, 0.1, 0.4, 0.4, 0.4])
    assert flushes == [2, 5, 8]
    assert pacer.batches == 3
    assert len(clock.sleeps) <= 4  # a sleep per tick, never one per item
    assert pacer.recorder.count == 8


def test_pacer_lateness_is_send_time_minus_schedule():
    clock = FakeClock()
    times = [0.0, 0.25, 0.25]
    pacer = SchedulePacer(clock, tick=0.1)
    pacer.run([0, 1, 2], lambda i: at(times[i]), lambda i: None)
    rec = pacer.recorder
    # sent at the ticks 0.0 and 0.3 (the first tick after 0.25)
    assert rec.count == 3
    assert rec.max_ms == 50
    assert rec.mean_ms == pytest.approx(100 / 3, abs=0.01)
    assert rec.over_limit == 0
    assert rec.summary()["events_sent"] == 3


def test_pacer_stamp_per_line_is_used_when_the_handler_stamps():
    clock = FakeClock()
    pacer = SchedulePacer(clock, tick=0.1)
    seen: list[int] = []

    def handle(i: int) -> None:
        clock.work(0.02)  # rendering takes time
        seen.append(pacer.stamp(at(0.0)))
        seen.append(pacer.stamp(at(0.0)))  # an item can be two log lines

    pacer.run([0], lambda i: at(0.0), handle)
    assert seen == [20, 20]
    assert pacer.recorder.count == 2  # not stamped a third time


def test_a_slow_handler_makes_events_late_and_none_are_dropped():
    clock = FakeClock()
    n = 50
    pacer = SchedulePacer(clock, tick=0.1)

    def handle(i: int) -> None:
        clock.work(0.1)  # 10 events/s possible, 50 are due at once

    pacer.run(list(range(n)), lambda i: at(0.0), handle)
    assert pacer.recorder.count == n  # nothing dropped
    assert pacer.recorder.max_ms >= 4900
    assert pacer.recorder.over_limit > 0
    assert not clock.sleeps  # always behind, so it never slept


def test_lateness_recorder_statistics():
    rec = LatenessRecorder()
    for ms in range(1, 101):
        rec.add(ms)
    rec.add(-5)  # never negative
    assert rec.count == 101 and rec.max_ms == 100
    assert rec.percentile_ms(0.99) == 99  # nearest rank: the 100th of 101 values
    assert rec.percentile_ms(1.0) == 100
    assert rec.percentile_ms(0.5) == 50
    rec.add(2500)
    assert rec.over_limit == 1 and rec.max_ms == 2500
    assert LatenessRecorder().summary()["max_lateness_ms"] == 0


def test_pacer_keeps_the_count_when_interrupted():
    clock = FakeClock(interrupt_after_sleeps=2)
    pacer = SchedulePacer(clock, tick=0.1)
    times = [0.0, 0.05, 5.0]
    with pytest.raises(KeyboardInterrupt):
        pacer.run([0, 1, 2], lambda i: at(times[i]), lambda i: None)
    assert pacer.done == 2 and pacer.recorder.count == 2


# -- a real run: UDP listener, SC #14 ----------------------------------------------------


class Udp:
    """A UDP syslog listener on 127.0.0.1 that notes when each datagram arrived."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.received: list[tuple[datetime, bytes]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data = self.sock.recvfrom(65535)[0]
            except TimeoutError:
                continue
            except OSError:
                return
            self.received.append((datetime.now(UTC), data))

    def stop(self) -> list[tuple[datetime, bytes]]:
        time.sleep(0.2)
        self._stop.set()
        self._thread.join(timeout=5)
        self.sock.close()
        return self.received


@pytest.mark.realtime_clock  # needs real wall-clock time (about 5 s)
def test_sc14_every_line_arrives_within_a_second_of_its_schedule(ws):
    listener = Udp()
    try:
        result = run_cli(
            ws,
            "--mode",
            "realtime",
            "--speed",
            "10x",
            "--out",
            f"syslog://127.0.0.1:{listener.port}?proto=udp",
            "--json",
        )
    finally:
        received = listener.stop()
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)["data"]
    bundle = only_bundle(ws)
    manifest = read_manifest(bundle)
    record = read_run(bundle)

    assert len(received) == len(manifest) == data["events"]
    assert len(manifest) >= 10
    # the same order: datagram k is manifest line k (one thread sends, UDP on loopback keeps order)
    arrivals = [moment for moment, _data in received]
    for moment, line in zip(arrivals, manifest, strict=True):
        delay = (moment - stamp(line["timestamp"])).total_seconds()
        assert -0.05 <= delay < 1.0, (line["id"], delay)

    block = record["realtime"]
    assert record["mode"] == "realtime" and record["status"] == "completed"
    assert record["speed"] == 10.0
    assert block["events_sent"] == len(manifest)
    assert block["max_lateness_ms"] == max(m["lateness_ms"] for m in manifest)
    assert 0 <= block["max_lateness_ms"] < 1000
    assert block["late_over_1s"] == 0
    assert block["p99_lateness_ms"] <= block["max_lateness_ms"]
    assert data["realtime"] == block and data["status"] == "completed"

    # the timestamps are scheduled wall times from t0, compressed by the speed
    t0 = stamp(record["t0"])
    assert t0.microsecond == 0 and bundle.name == f"rt-small-{t0:%Y%m%dT%H%M%SZ}"
    first = min(stamp(m["timestamp"]) for m in manifest if m["step"] == "s1-exploit")
    assert first == t0 + timedelta(seconds=0.1)  # +1 s of scenario time at 10x
    last = max(stamp(m["timestamp"]) for m in manifest)
    assert last <= t0 + timedelta(seconds=1.5)  # 15 s of scenario time at 10x
    assert all(isinstance(m["lateness_ms"], int) and m["lateness_ms"] >= 0 for m in manifest)

    truth = (bundle / "GROUND_TRUTH.md").read_text(encoding="utf-8")
    assert "Mode: realtime" in truth and "Speed: 10x" in truth and "t0:" in truth
    assert f"{t0:%Y-%m-%d %H:%M:%S}Z" in truth  # a scheduled wall time, not the scenario's start
    assert "2026-11-30" not in truth.split("## Timeline")[1]


@pytest.mark.realtime_clock
def test_realtime_with_the_file_sink_writes_the_bundle_and_shows_lateness(ws):
    result = run_cli(ws, "--mode", "realtime", "--speed", "20x")
    assert result.exit_code == 0, result.output
    assert "lateness: max" in result.output and "speed: 20x" in result.output
    bundle = only_bundle(ws)
    assert (bundle / "logs").is_dir()
    lines = sum(
        len(p.read_text(encoding="utf-8").splitlines()) for p in (bundle / "logs").glob("*")
    )
    assert lines == len(read_manifest(bundle))


def test_the_same_items_as_backfill_render_in_realtime(ws, monkeypatch):
    """Same (device, event_type) per item as backfill; a fake clock makes the run instant."""
    assert run_cli(ws).exit_code == 0
    backfill = read_manifest(ws / "runs" / "rt-small-20261130T070000Z")
    clock = AutoClock()
    monkeypatch.setattr("synthlog.services.run.SystemClock", lambda: clock)
    assert run_cli(ws, "--mode", "realtime", "--speed", "100x").exit_code == 0
    folders = [p for p in (ws / "runs").iterdir() if p.name != "rt-small-20261130T070000Z"]
    assert len(folders) == 1
    realtime = read_manifest(folders[0])

    def kinds(manifest: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
        return [(m["device"], m["event_type"], m["step"] or "-") for m in manifest]

    assert kinds(realtime) == kinds(backfill)
    assert all("lateness_ms" in m for m in realtime)
    assert all("lateness_ms" not in m for m in backfill)
    assert read_run(ws / "runs" / "rt-small-20261130T070000Z")["status"] == "completed"
    assert "realtime" not in read_run(ws / "runs" / "rt-small-20261130T070000Z")


# -- Ctrl+C ------------------------------------------------------------------------------


class AutoClock:
    """Fake wall time from a real start; sleeps advance it, so a run takes no real time.

    `interrupt_after` raises KeyboardInterrupt in `sleep` once that many log lines were sent
    (the sink counts them through `sent`).
    """

    def __init__(self, interrupt_after: int | None = None) -> None:
        self.t = 0.0
        self.base = datetime.now(UTC)
        self.interrupt_after = interrupt_after
        self.sent = lambda: 0

    def monotonic(self) -> float:
        return self.t

    def now(self) -> datetime:
        return self.base + timedelta(seconds=self.t)

    def sleep(self, seconds: float) -> None:
        if self.interrupt_after is not None and self.sent() >= self.interrupt_after:
            raise KeyboardInterrupt
        self.t += seconds


def test_ctrl_c_writes_run_json_as_interrupted_with_only_the_sent_events(ws, monkeypatch):
    clock = AutoClock(interrupt_after=4)
    monkeypatch.setattr("synthlog.services.run.SystemClock", lambda: clock)
    from synthlog.scenario import bundle as bundle_module

    original = bundle_module.ManifestWriter.write

    count = {"n": 0}

    def counting(self: Any, entry: dict[str, Any]) -> None:
        count["n"] += 1
        original(self, entry)

    monkeypatch.setattr(bundle_module.ManifestWriter, "write", counting)
    clock.sent = lambda: count["n"]

    result = run_cli(ws, "--mode", "realtime", "--speed", "10x", "--json")
    assert result.exit_code == 130, result.output
    envelope = json.loads(result.output)
    assert envelope["error"]["type"] == "RunInterrupted"
    bundle = only_bundle(ws)
    record = read_run(bundle)
    manifest = read_manifest(bundle)
    assert record["status"] == "interrupted" and record["interrupted"] is True
    assert record["mode"] == "realtime"
    assert 4 <= len(manifest) < 20  # stopped early: only what was sent
    assert record["counts"]["total"] == len(manifest)
    assert record["realtime"]["events_sent"] == len(manifest)
    assert envelope["data"]["status"] == "interrupted"
    truth = (bundle / "GROUND_TRUTH.md").read_text(encoding="utf-8")
    assert "The run was interrupted at scenario time" in truth
    assert (bundle / "scenario.resolved.yaml").is_file()


def test_ctrl_c_before_the_first_event_still_writes_the_bundle(ws, monkeypatch):
    clock = AutoClock(interrupt_after=0)
    monkeypatch.setattr("synthlog.services.run.SystemClock", lambda: clock)
    result = run_cli(ws, "--mode", "realtime")
    assert result.exit_code == 130
    record = read_run(only_bundle(ws))
    assert record["status"] == "interrupted" and record["realtime"]["events_sent"] == 0
    assert read_manifest(only_bundle(ws)) == []


def test_backfill_run_json_has_a_completed_status(ws):
    assert run_cli(ws).exit_code == 0
    record = read_run(ws / "runs" / "rt-small-20261130T070000Z")
    assert record["status"] == "completed" and record["interrupted"] is False
