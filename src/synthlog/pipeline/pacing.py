"""Realtime pacing: send events in wall-clock time, one batch per tick.

The pacer follows a `Pattern`: at every tick it works out how many events are due since the
start (the integral of the target rate, floored), and sends the difference as one batch. Nothing
sleeps per event, so the rate does not depend on timer resolution. Fractions carry over between
ticks because the due count is always computed from the start, never per tick.

If the sink falls behind, the backlog is worked off at most `CATCHUP` times the pattern's peak
rate per tick, so a stall never turns into an unbounded burst. The worst delay of an event
against its schedule is recorded in `PaceRecorder.max_lag`. When a `duration` ends first,
events still unsent are dropped and counted in the report.

The clock is injectable (`Clock`), so tests run with a fake one instantly.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import islice
from typing import Protocol, TypeVar

from synthlog.pipeline.patterns import Pattern

T = TypeVar("T")

TICK = 0.1  # seconds between batches
CATCHUP = 2.0  # a backlog is sent at up to this many times the peak rate
WINDOW = 10.0  # seconds per reported EPS window


class Clock(Protocol):
    def monotonic(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...

    def now(self) -> datetime: ...


class SystemClock:
    """The real clock."""

    def monotonic(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def now(self) -> datetime:
        return datetime.now(UTC)


class Interrupted(Exception):
    """The run was stopped with Ctrl+C; `stats` counts what was sent before."""

    def __init__(self, stats: object) -> None:
        super().__init__("interrupted")
        self.stats = stats


def window_index(elapsed: float) -> int:
    """Window k covers the send times in (10k, 10k+10]: a tick on a boundary closes a window."""
    return max(0, math.ceil(round(elapsed, 6) / WINDOW) - 1)


@dataclass
class PaceRecorder:
    """What a paced run did: events per 10-second window of wall-clock time, and lag."""

    sent: int = 0
    elapsed: float = 0.0  # seconds from start to the last tick (or the interruption)
    max_lag: float = 0.0  # worst delay of an event against its schedule, seconds
    capped_ticks: int = 0  # ticks where the catch-up cap held a backlog back
    dropped: int = 0  # events due but not sent when the duration ended
    windows: dict[int, int] = field(default_factory=dict)

    def add(self, elapsed: float, n: int) -> None:
        if n:
            index = window_index(elapsed)
            self.windows[index] = self.windows.get(index, 0) + n
            self.sent += n


def planned_total(pattern: Pattern, count: int | None, duration: float | None) -> int:
    """How many events a paced run is due to send: whichever of count and duration comes first."""
    expected = None if duration is None else math.floor(pattern.cumulative(duration) + 1e-6)
    if count is None and expected is None:
        raise ValueError("a paced run needs a count or a duration")
    if count is None:
        assert expected is not None
        return expected
    return count if expected is None else min(count, expected)


class Pacer:
    """Sends `total` events following `pattern`, stopping at `duration` seconds if given."""

    def __init__(
        self,
        pattern: Pattern,
        total: int,
        duration: float | None = None,
        clock: Clock | None = None,
        tick: float = TICK,
    ) -> None:
        self.pattern = pattern
        self.total = total
        self.duration = duration
        self.clock = clock or SystemClock()
        self.tick = tick
        self.recorder = PaceRecorder()
        # biggest batch per tick: the peak rate over a tick, times the catch-up factor
        self._cap = max(1, math.ceil(CATCHUP * pattern.peak_rate * tick))

    def run(self, items: Iterator[T], handle: Callable[[T], None]) -> PaceRecorder:
        """Pull events from `items` in time and pass each to `handle`.

        Exceptions from `handle` (and KeyboardInterrupt) propagate; the recorder keeps
        what was sent until then.
        """
        rec, clock, pattern = self.recorder, self.clock, self.pattern
        t0 = clock.monotonic()
        elapsed = previous = 0.0
        dry = False
        try:
            while rec.sent < self.total:
                previous, elapsed = elapsed, clock.monotonic() - t0
                final = self.duration is not None and elapsed >= self.duration - 1e-9
                horizon = min(elapsed, self.duration) if self.duration is not None else elapsed
                due = min(self.total, math.floor(pattern.cumulative(horizon) + 1e-6))
                backlog = due - rec.sent
                if backlog > 0:
                    if backlog > self._cap * 3 // 4:  # behind: find when the oldest event was due
                        lag = elapsed - pattern.time_of(rec.sent + 1, horizon)
                    else:  # on pace: due since the last tick, so at most that late
                        lag = elapsed - previous
                    rec.max_lag = max(rec.max_lag, lag)
                    batch = min(backlog, self._cap)
                    if batch < backlog:
                        rec.capped_ticks += 1
                    done = 0
                    try:
                        for item in islice(items, batch):
                            handle(item)
                            done += 1
                    finally:
                        rec.add(elapsed, done)
                    if done < batch:  # the source ran dry
                        dry = True
                        break
                if final:
                    break
                wake = (math.floor(elapsed / self.tick + 1e-6) + 1) * self.tick
                if self.duration is not None:
                    wake = min(wake, self.duration)
                clock.sleep(max(0.0, wake - (clock.monotonic() - t0)))
            if not dry:
                rec.dropped = self.total - rec.sent
        finally:
            rec.elapsed = max(elapsed, clock.monotonic() - t0)
        return rec


LATE_LIMIT_MS = 1000  # an event later than this counts in `late_over_1s` (SC #14)


@dataclass
class LatenessRecorder:
    """How late log lines were against their schedule, in whole milliseconds (never negative).

    Keeps a histogram instead of every value, so a long run stays small.
    """

    count: int = 0
    total_ms: int = 0
    max_ms: int = 0
    over_limit: int = 0  # lines later than `LATE_LIMIT_MS`
    histogram: dict[int, int] = field(default_factory=dict)

    def add(self, ms: int) -> None:
        ms = max(0, ms)
        self.count += 1
        self.total_ms += ms
        self.max_ms = max(self.max_ms, ms)
        if ms > LATE_LIMIT_MS:
            self.over_limit += 1
        self.histogram[ms] = self.histogram.get(ms, 0) + 1

    @property
    def mean_ms(self) -> float:
        return round(self.total_ms / self.count, 3) if self.count else 0.0

    def percentile_ms(self, share: float) -> int:
        """Nearest-rank percentile (`share` from 0 to 1) of the lateness values."""
        if not self.count:
            return 0
        rank = max(1, math.ceil(share * self.count))
        seen = 0
        for ms in sorted(self.histogram):
            seen += self.histogram[ms]
            if seen >= rank:
                return ms
        return self.max_ms

    def summary(self) -> dict[str, float | int]:
        """The `realtime` block of run.json."""
        return {
            "events_sent": self.count,
            "max_lateness_ms": self.max_ms,
            "mean_lateness_ms": self.mean_ms,
            "p99_lateness_ms": self.percentile_ms(0.99),
            "late_over_1s": self.over_limit,
        }


class SchedulePacer:
    """Sends items at their scheduled wall-clock times, one batch per tick.

    At every tick all items whose time has come are handed to `handle` in order, then `flush`
    is called once. The pacer never sleeps per item: it sleeps to the next tick, and not at all
    while a backlog is due. Lateness is the actual send time minus the scheduled time; an item
    is never dropped, so a slow `handle` only makes later items later. `handle` should call
    `stamp(scheduled)` once for each log line it sends (it gets the lateness in ms back, for
    the manifest); an item for which it does not, is stamped after `handle` returns.

    `KeyboardInterrupt` and errors from `handle` propagate; `done` and `recorder` keep what was
    sent until then.
    """

    def __init__(self, clock: Clock | None = None, tick: float = TICK) -> None:
        self.clock = clock or SystemClock()
        self.tick = tick
        self.recorder = LatenessRecorder()
        self.done = 0  # items handled
        self.batches = 0
        self._stamped = 0

    def stamp(self, scheduled: datetime) -> int:
        """Record a line sent now against its scheduled time; returns the lateness in ms."""
        ms = max(0, round((self.clock.now() - scheduled).total_seconds() * 1000))
        self.recorder.add(ms)
        self._stamped += 1
        return ms

    def run(
        self,
        items: Sequence[T],
        time_of: Callable[[T], datetime],
        handle: Callable[[T], None],
        flush: Callable[[], None] | None = None,
    ) -> LatenessRecorder:
        """`items` must be in time order."""
        clock, total = self.clock, len(items)
        start = clock.monotonic()
        while self.done < total:
            now = clock.now()
            sent = False
            while self.done < total and time_of(items[self.done]) <= now:
                item = items[self.done]
                before = self._stamped
                handle(item)
                if self._stamped == before:
                    self.stamp(time_of(item))
                self.done += 1
                sent = True
            if sent:
                self.batches += 1
                if flush is not None:
                    flush()
                if self.done < total and time_of(items[self.done]) <= clock.now():
                    continue  # still behind: no sleep
            if self.done >= total:
                break
            elapsed = clock.monotonic() - start
            wake = (math.floor(elapsed / self.tick + 1e-6) + 1) * self.tick
            clock.sleep(max(0.0, wake - elapsed))
        return self.recorder
