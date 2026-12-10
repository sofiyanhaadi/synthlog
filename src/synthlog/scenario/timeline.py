"""Scenario timeline (SPEC 4.4.4): the activities of steps and red herrings, in time order.

A moment (step or red herring) happens at `start + at`. Its activities run in the order they
are written, and each is repeated `count` times. The first of them is at `at` exactly; every
one after it follows the one before by a whole number of seconds drawn from 1 to 5, from a
generator seeded by the run seed and the moment's id (`MAX_GAP`). Which moments exist, and what
they hold, does not change the gaps of another moment. Items at the same time keep the order
steps, then red herrings, each in the order of the file. Background noise (SPEC 4.4.5) is made
by `scenario.background` and joined with `merge_background`: at the same time it comes after
the steps and the red herrings.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from synthlog.scenario.activity import Activity
from synthlog.scenario.schema import Scenario

MAX_GAP = 5  # seconds: the gap between two repeats is a whole number of seconds from 1 to this


@dataclass(frozen=True)
class TimelineItem:
    """One activity occurrence, or one raw line, at one time."""

    time: datetime
    step: str | None  # None for background noise
    label: str  # attack (a step), benign (a red herring) or background
    mitre: tuple[str, ...]
    expect: tuple[dict[str, Any], ...]
    index: int  # position in the moment's `activities` (the device's position for raw lines)
    occurrence: int  # 0-based repeat number (`count`)
    activity: Activity | None = None
    raw: tuple[str, str] | None = None  # (device id, line) instead of an activity
    route_id: str | None = None  # background: names the route shared by items with the same hosts

    @property
    def key(self) -> str:
        """Names this occurrence in a seed: the same for every device that records it."""
        name = self.step if self.step is not None else f"~background/{self.route_id}"
        return f"{name}/{self.index}/{self.occurrence}"

    @property
    def route_key(self) -> tuple[str, int]:
        """Where the router's answer for this item is kept (`Routes` in `scenario.backfill`)."""
        if self.step is None:
            return (self.route_id or "", 0)
        return (self.step, self.index)


def build_timeline(scenario: Scenario, seed: int) -> list[TimelineItem]:
    """Every occurrence of every activity (and raw line), ordered by time."""
    items: list[TimelineItem] = []
    for label, moments in (("attack", scenario.steps), ("benign", scenario.red_herrings)):
        for moment in moments:
            at = scenario.start + timedelta(seconds=moment.at_seconds)
            common: dict[str, Any] = {
                "step": moment.id,
                "label": label,
                "mitre": tuple(moment.mitre),
                "expect": tuple(e.model_dump(exclude_none=True) for e in moment.expect),
            }
            gaps = random.Random(f"{seed}/timeline/{moment.id}")
            offset = 0
            for index, activity in enumerate(moment.activities):
                for occurrence in range(activity.count):
                    items.append(
                        TimelineItem(
                            time=at + timedelta(seconds=offset),
                            index=index,
                            occurrence=occurrence,
                            activity=activity,
                            **common,
                        )
                    )
                    offset += gaps.randint(1, MAX_GAP)
            index = 0
            for device, lines in moment.raw.items():
                for line in lines:
                    items.append(
                        TimelineItem(
                            time=at, index=index, occurrence=0, raw=(device, line), **common
                        )
                    )
                    index += 1
    items.sort(key=lambda item: item.time)  # stable: ties keep steps first, in file order
    return items


def merge_background(
    items: list[TimelineItem], background: list[TimelineItem]
) -> list[TimelineItem]:
    """Steps and red herrings plus background, by time; at the same time the background is last."""
    return sorted([*items, *background], key=lambda item: item.time)
