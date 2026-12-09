"""Rate patterns: pure functions from time to a target event rate (Mode 1, realtime).

All times are seconds since the run started. A pattern is described by `Pattern`; `rate_at`
is the target rate and `cumulative` the number of events due by then (its integral), which is
what the pacer follows, so the totals stay exact whatever the tick size.

- steady:  `base` events per second, constant.
- burst:   `base` per second, but the last `burst_length` seconds of every `burst_period`
           seconds run at `base * burst_factor` (defaults: 10 s of 5x every 60 s).
- diurnal: a sinusoid over 24 hours with `base` as the mean: `base * (1 + amplitude * sin(..))`,
           peak at `peak_hour` UTC (default 12:00, amplitude 0.6, so 0.4x at the trough and
           1.6x at the peak). It follows the wall clock, so a short run sees a slow slope.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Literal

PatternName = Literal["steady", "burst", "diurnal"]
PATTERNS: tuple[PatternName, ...] = ("steady", "burst", "diurnal")

DAY = 86_400.0

_RATE_RE = re.compile(r"^\s*([0-9]*\.?[0-9]+)\s*(?:/\s*(s|sec|m|min|h|hr))?\s*$", re.IGNORECASE)
_UNIT_SECONDS = {None: 1.0, "s": 1.0, "sec": 1.0, "m": 60.0, "min": 60.0, "h": 3600.0, "hr": 3600.0}
_DURATION_RE = re.compile(r"^\s*([0-9]*\.?[0-9]+)\s*(s|m|h|d)?\s*$", re.IGNORECASE)
_DURATION_SECONDS = {None: 1.0, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86_400.0}


def parse_rate(value: str | int | float) -> float:
    """`500/s`, `30000/m`, `10/h` or a plain number (per second) to events per second."""
    match = _RATE_RE.match(str(value))
    if not match:
        raise ValueError(f"invalid rate '{value}'; use e.g. 500/s, 30000/m or 200")
    unit = match.group(2).lower() if match.group(2) else None
    rate = float(match.group(1)) / _UNIT_SECONDS[unit]
    if rate <= 0:
        raise ValueError(f"invalid rate '{value}': must be above zero")
    return rate


def parse_duration(value: str | int | float) -> float:
    """`30s`, `30m`, `2h`, `1d` or a plain number (seconds) to seconds."""
    match = _DURATION_RE.match(str(value))
    if not match:
        raise ValueError(f"invalid duration '{value}'; use e.g. 30s, 30m or 2h")
    unit = match.group(2).lower() if match.group(2) else None
    seconds = float(match.group(1)) * _DURATION_SECONDS[unit]
    if seconds <= 0:
        raise ValueError(f"invalid duration '{value}': must be above zero")
    return seconds


@dataclass(frozen=True)
class Pattern:
    """A rate pattern around `base` events per second."""

    name: PatternName = "steady"
    base: float = 1.0
    # burst
    burst_factor: float = 5.0
    burst_period: float = 60.0
    burst_length: float = 10.0
    # diurnal
    amplitude: float = 0.6
    peak_hour: float = 12.0
    start_tod: float = 0.0  # seconds after UTC midnight at t = 0

    def __post_init__(self) -> None:
        if self.base <= 0:
            raise ValueError("base rate must be above zero")
        if self.name == "burst" and not (0 < self.burst_length < self.burst_period):
            raise ValueError("burst_length must be above 0 and below burst_period")
        if self.name == "burst" and self.burst_factor < 1:
            raise ValueError("burst_factor must be at least 1")
        if self.name == "diurnal" and not 0 <= self.amplitude < 1:
            raise ValueError("amplitude must be from 0 up to (not including) 1")

    @property
    def peak_rate(self) -> float:
        """The highest target rate the pattern reaches."""
        if self.name == "burst":
            return self.base * self.burst_factor
        if self.name == "diurnal":
            return self.base * (1 + self.amplitude)
        return self.base

    def _phase(self, t: float) -> float:
        """Angle of the diurnal sine at `t`: zero crossing six hours before the peak."""
        return 2 * math.pi * (self.start_tod + t - (self.peak_hour - 6) * 3600.0) / DAY

    def rate_at(self, t: float) -> float:
        """Target events per second at time `t`."""
        if self.name == "burst":
            in_burst = (t % self.burst_period) >= self.burst_period - self.burst_length
            return self.base * (self.burst_factor if in_burst else 1.0)
        if self.name == "diurnal":
            return self.base * (1 + self.amplitude * math.sin(self._phase(t)))
        return self.base

    def cumulative(self, t: float) -> float:
        """Events due in [0, t]: the integral of `rate_at`."""
        if t <= 0:
            return 0.0
        if self.name == "burst":
            quiet = self.burst_period - self.burst_length
            whole, rest = divmod(t, self.burst_period)
            per_period = self.base * (quiet + self.burst_factor * self.burst_length)
            tail = self.base * min(rest, quiet) + self.base * self.burst_factor * max(
                0.0, rest - quiet
            )
            return whole * per_period + tail
        if self.name == "diurnal":
            k = DAY / (2 * math.pi)
            return self.base * (
                t + self.amplitude * k * (math.cos(self._phase(0.0)) - math.cos(self._phase(t)))
            )
        return self.base * t

    def time_of(self, n: float, horizon: float) -> float:
        """Earliest time (searched up to `horizon`) by which `n` events are due."""
        lo, hi = 0.0, max(horizon, 0.0)
        if self.cumulative(hi) < n:
            return hi
        for _ in range(48):
            mid = (lo + hi) / 2
            if self.cumulative(mid) >= n:
                hi = mid
            else:
                lo = mid
        return hi
