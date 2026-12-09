"""The timing part of `run.json`: EPS per 10-second window of wall-clock time."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from synthlog.pipeline.pacing import WINDOW, PaceRecorder
from synthlog.pipeline.patterns import Pattern

TOLERANCE = 0.10  # windows further than this from the target are counted as outside


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def eps_report(
    recorder: PaceRecorder,
    pattern: Pattern,
    started: datetime,
    duration: float | None = None,
) -> dict[str, Any]:
    """Windows and a summary. Window k covers seconds [10k, 10k+10) after `started`.

    `target_eps` is the mean target rate over the window, from the pattern. The last window
    is `partial` when the run ended inside it (its eps is over the time actually run); only
    complete windows count in the summary.
    """
    end = recorder.elapsed if duration is None else min(recorder.elapsed, duration)
    last = max(int(end // WINDOW), max(recorder.windows, default=0))
    windows: list[dict[str, Any]] = []
    for index in range(last + 1):
        begin = index * WINDOW
        length = min(WINDOW, max(end - begin, 0.0))
        if length <= 0:
            break
        events = recorder.windows.get(index, 0)
        target = (pattern.cumulative(begin + length) - pattern.cumulative(begin)) / length
        windows.append(
            {
                "start": _iso(started + timedelta(seconds=begin)),
                "events": events,
                "eps": round(events / length, 3),
                "target_eps": round(target, 3),
                "deviation_pct": round((events / length / target - 1) * 100, 2),
                "partial": length < WINDOW - 1e-6,
            }
        )
    complete = [w for w in windows if not w["partial"]]
    summary: dict[str, Any] = {
        "window_seconds": int(WINDOW),
        "windows": len(windows),
        "complete_windows": len(complete),
        "tolerance_pct": TOLERANCE * 100,
        "outside_tolerance": sum(abs(w["deviation_pct"]) > TOLERANCE * 100 for w in complete),
        "min_eps": min((w["eps"] for w in complete), default=None),
        "max_eps": max((w["eps"] for w in complete), default=None),
        "mean_eps": (
            round(sum(w["eps"] for w in complete) / len(complete), 3) if complete else None
        ),
        "max_deviation_pct": max((abs(w["deviation_pct"]) for w in complete), default=None),
    }
    return {
        "windows": windows,
        "summary": summary,
        "lag": {
            "max_seconds": round(recorder.max_lag, 4),
            "capped_ticks": recorder.capped_ticks,
            "dropped_events": recorder.dropped,
        },
    }
