"""Count the events that used synthetic (agent-invented) pool items, for run.json."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class SyntheticTally:
    """Events with at least one synthetic pool item, per source and per (pool, item)."""

    events: int = 0
    by_source: dict[str, int] = field(default_factory=dict)
    items: dict[tuple[str, str, str], int] = field(default_factory=dict)  # source, pool, item

    def add(self, source: str, picks: tuple[tuple[str, str], ...]) -> None:
        """Count one event of `source` that drew these (pool, item) pairs."""
        self.events += 1
        self.by_source[source] = self.by_source.get(source, 0) + 1
        for pool, item in picks:
            key = (source, pool, item)
            self.items[key] = self.items.get(key, 0) + 1

    def record(self) -> dict[str, Any] | None:
        """The `synthetic` block of run.json; None when no event used a synthetic item."""
        if not self.events:
            return None
        return {
            "events": self.events,
            "by_source": dict(self.by_source),
            "items": [
                {"source": source, "pool": pool, "item": item, "events": n}
                for (source, pool, item), n in sorted(self.items.items())
            ],
        }
