"""Replay pipeline (Mode 1): send the lines of an existing log again, optionally moved in time.

`Source` holds the lines of a file and, when retiming, what `Retimer` found in each. Its
`lines()` yields them pass after pass (one pass, or forever with `loop`). All time fields of
all lines move by the same whole number of seconds, so the gaps between lines and between the
fields of a line stay as they were:

- The anchor is the first time field (profile field order, the envelope excluded) of the first
  line that can be retimed. The delta is the target time minus the anchor, rounded to whole
  seconds. A value without a zone is read in the line's own zone: the offset of its first
  zone-bearing time field (or the RFC 5424 header), else UTC for a profile whose times are UTC,
  else the zone of the target time, else UTC.
- Pass k of a loop moves everything by `delta + k * period`. The period is the time the file
  spans (latest minus earliest anchor, rounded up to whole seconds) plus one typical gap (the
  median positive gap between consecutive lines, rounded up, at least 1 s), so the first line of
  a pass is always later than the last line of the one before.
- A line that cannot be retimed is sent as it is and counted in `not_retimed`.
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import islice

from synthlog.errors import SendError
from synthlog.output.sinks import Sink
from synthlog.pipeline.pacing import Interrupted, Pacer
from synthlog.pipeline.retime import LineTimes, Retimer


@dataclass
class ReplayStats:
    device_id: str
    profile_id: str = ""
    total: int = 0
    not_retimed: int = 0  # lines sent unchanged because their time could not be read
    loops: int = 0  # passes over the file that were started
    delta_seconds: int | None = None  # the shift of the first pass, once it is known


class ReplayAborted(Exception):
    """Delivery failed part-way; `stats` counts only lines the sink accepted."""

    def __init__(self, stats: ReplayStats, cause: SendError) -> None:
        super().__init__(str(cause))
        self.stats = stats
        self.cause = cause


@dataclass
class Analysis:
    """What the retimer found in a file."""

    times: list[LineTimes | None]  # per line; None: cannot be retimed
    local_offset: timedelta | None  # the device zone stated by the first retimable line

    @property
    def retimable(self) -> int:
        return sum(t is not None for t in self.times)

    @property
    def first(self) -> int | None:
        return next((i for i, t in enumerate(self.times) if t is not None), None)


def analyze(retimer: Retimer, lines: list[str]) -> Analysis:
    times = [retimer.analyze(line) for line in lines]
    first = next((t for t in times if t is not None), None)
    return Analysis(times, first.local_offset if first else None)


def line_zone(analysis: Analysis, profile_utc: bool, target: datetime | None = None) -> timedelta:
    """The zone naive time values are read in (see the module notes)."""
    if analysis.local_offset is not None:
        return analysis.local_offset
    if profile_utc:
        return timedelta(0)
    if target is not None and target.utcoffset() is not None:
        return target.utcoffset() or timedelta(0)
    return timedelta(0)


def _instant(times: LineTimes, zone: timedelta) -> datetime:
    """The anchor of a line as a naive UTC time."""
    unit = times.anchor
    return unit.wall - (unit.offset if unit.offset is not None else zone)


def delta_seconds(analysis: Analysis, zone: timedelta, target: datetime) -> int:
    """Whole seconds from the anchor to `target` (naive targets are read in `zone`)."""
    first = analysis.first
    assert first is not None and analysis.times[first] is not None
    anchor = _instant(analysis.times[first], zone)  # type: ignore[arg-type]
    if target.utcoffset() is not None:
        moment = target.astimezone(UTC).replace(tzinfo=None)
    else:
        moment = target - zone
    return round((moment - anchor).total_seconds())


def loop_period(analysis: Analysis, zone: timedelta) -> int:
    """Seconds one more pass moves the lines: the file's time span plus a typical gap."""
    instants = [_instant(t, zone) for t in analysis.times if t is not None]
    span = (max(instants) - min(instants)).total_seconds() if instants else 0.0
    gaps = [
        gap
        for a, b in zip(instants, instants[1:], strict=False)
        if (gap := (b - a).total_seconds()) > 0
    ]
    typical = statistics.median(gaps) if gaps else 1.0
    return math.ceil(span) + max(1, math.ceil(typical))


@dataclass
class Source:
    """The lines to send and how to move them in time.

    `retimer` None sends every line as it is. Otherwise `target` gives the delta of the first
    pass the moment the first line is taken (so `now` means the send time of that line).
    """

    lines: list[str]
    retimer: Retimer | None = None
    analysis: Analysis | None = None
    period: int = 0
    loop: bool = False
    first_delta: Callable[[], int] | None = None

    def pass_lines(self, number: int, delta: int) -> Iterator[tuple[str, bool]]:
        """One pass: (line to send, whether its time could not be moved)."""
        if self.retimer is None or self.analysis is None:
            for line in self.lines:
                yield line, False
            return
        shift = timedelta(seconds=delta + number * self.period)
        for line, times in zip(self.lines, self.analysis.times, strict=True):
            if times is None:
                yield line, True
            else:
                yield self.retimer.render(line, times, shift), False

    def stream(self, stats: ReplayStats) -> Iterator[tuple[str, bool]]:
        delta = 0
        if self.retimer is not None and self.first_delta is not None:
            delta = self.first_delta()
            stats.delta_seconds = delta
        number = 0
        while True:
            stats.loops = number + 1
            yield from self.pass_lines(number, delta)
            if not self.loop:
                return
            number += 1


def run_replay(
    source: Source,
    sink: Sink,
    stats: ReplayStats,
    *,
    limit: int | None = None,
    pacer: Pacer | None = None,
) -> ReplayStats:
    """Send the lines into `sink` (paced when there is a `pacer`), at most `limit` of them.

    Raises ReplayAborted when the sink fails and Interrupted on Ctrl+C; both carry the stats.
    """
    items: Iterator[tuple[str, bool]] = source.stream(stats)
    if limit is not None:
        items = islice(items, limit)

    def send(item: tuple[str, bool]) -> None:
        text, unchanged = item
        sink.write(stats.device_id, text, stats.profile_id)
        stats.total += 1
        stats.not_retimed += unchanged

    try:
        if pacer is None:
            for item in items:
                send(item)
        else:
            pacer.run(items, send)
        sink.flush()
    except SendError as exc:
        raise ReplayAborted(stats, exc) from exc
    except KeyboardInterrupt as exc:
        raise Interrupted(stats) from exc
    return stats
