"""Throughput of the render path (target 5,000 events/s).

Slow, so run by hand: `pytest -m perf -s`.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from synthlog.output.sinks import FileSink
from synthlog.pipeline.fire import run_fire
from synthlog.pipeline.pacing import Pacer
from synthlog.pipeline.patterns import Pattern
from synthlog.profiles import loader

pytestmark = pytest.mark.perf

ROOT = Path(__file__).parents[2]
PROFILE = "fortinet.fortigate.traffic"  # an approved, neutral traffic-log profile
MIN_EPS = 5000
EVENTS = 60_000


def _profile():
    found, _ = loader.discover(ROOT / "profiles")
    item = found[PROFILE]
    assert item.profile.status == "approved"
    return item.profile


def test_render_to_file_reaches_5000_eps(tmp_path):
    from datetime import UTC, datetime

    profile = _profile()
    sink = FileSink(tmp_path)
    started = time.perf_counter()
    stats = run_fire(
        profile,
        sink,
        seed=1,
        start=datetime(2026, 11, 30, tzinfo=UTC),
        interval=0.001,
        count=EVENTS,
    )
    sink.close()
    seconds = time.perf_counter() - started
    eps = stats.total / seconds
    print(f"\nrender to file: {stats.total} events in {seconds:.2f}s = {eps:,.0f} EPS")
    assert stats.total == EVENTS
    assert eps >= MIN_EPS


def test_real_clock_steady_rate_within_ten_percent(tmp_path):
    """A real 25 s run at 2000/s: both full 10 s windows within +/-10% of the target."""
    from datetime import UTC, datetime

    from synthlog.pipeline.report import eps_report

    profile = _profile()
    pattern = Pattern("steady", 2000)
    pacer = Pacer(pattern, 50_000, 25.0)
    began = datetime.now(UTC)
    sink = FileSink(tmp_path)
    run_fire(
        profile,
        sink,
        seed=1,
        start=began,
        interval=1.0,
        count=50_000,
        pacer=pacer,
    )
    sink.close()
    report = eps_report(pacer.recorder, pattern, began, 25.0)
    print(f"\nwindows: {[(w['eps'], w['partial']) for w in report['windows']]}")
    print(f"lag: {report['lag']}")
    assert report["summary"]["complete_windows"] == 2
    assert report["summary"]["outside_tolerance"] == 0
