"""Realtime time mapping (SPEC 4.4.6, Task 26): scenario time to wall-clock time.

A realtime run ignores the scenario's `start` as a clock origin. `t0` is the run's own start,
a whole second in UTC; an item at scenario time T is scheduled at `t0 + (T - start) / speed`.
Everything that has a time in the scenario (steps, red herrings, the gaps of `count`, background
arrivals) is mapped the same way, so a background rate of R per second becomes R x speed per
second of wall time. The timestamp a line carries is its scheduled wall time, not the moment it
was sent.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from synthlog.errors import InputError

DEFAULT_SPEED = 1.0
MAX_SPEED = 1000.0
LEAD = timedelta(seconds=1)  # t0 is at least this long after the run starts, for set-up time

_SPEED = re.compile(r"^\s*(\d+(?:\.\d+)?|\.\d+)\s*[xX]?\s*$")


def parse_speed(text: str) -> float:
    """`10x`, `1x`, `0.5x` or a plain number; more than 0 and at most `MAX_SPEED`."""
    match = _SPEED.match(text)
    if match is None:
        raise InputError(f"invalid --speed '{text}'; use a number like 10x, 1x or 0.5x")
    speed = float(match.group(1))
    if speed <= 0:
        raise InputError(f"invalid --speed '{text}'; the speed must be more than 0")
    if speed > MAX_SPEED:
        raise InputError(f"invalid --speed '{text}'; the speed is at most {MAX_SPEED:g}x")
    return speed


def format_speed(speed: float) -> str:
    return f"{speed:g}x"


def round_up_second(moment: datetime) -> datetime:
    """The first whole second at or after `moment`, in UTC."""
    moment = moment.astimezone(UTC)
    whole = moment.replace(microsecond=0)
    return whole if moment == whole else whole + timedelta(seconds=1)


@dataclass(frozen=True)
class Schedule:
    """Maps scenario time to wall time: `t0 + (T - origin) / speed`."""

    t0: datetime
    origin: datetime  # the scenario's `start`
    speed: float

    @classmethod
    def starting(cls, now: datetime, origin: datetime, speed: float) -> Schedule:
        return cls(round_up_second(now + LEAD), origin, speed)

    def wall(self, moment: datetime) -> datetime:
        return self.t0 + (moment - self.origin) / self.speed

    def scenario(self, wall: datetime) -> datetime:
        """The scenario time that is playing at wall time `wall` (never before the start)."""
        elapsed = max(timedelta(0), wall - self.t0)
        return self.origin + timedelta(seconds=elapsed.total_seconds() * self.speed)

    def wall_duration(self, seconds: float) -> float:
        return seconds / self.speed


def wall_seconds_text(seconds: float) -> str:
    """`12 s`, `7 min 12 s`, `1 h 2 min` for a wall-clock length."""
    total = math.ceil(seconds - 1e-9)
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    parts = [f"{hours} h"] if hours else []
    if minutes:
        parts.append(f"{minutes} min")
    if secs or not parts:
        parts.append(f"{secs} s")
    return " ".join(parts)
