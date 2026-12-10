"""`GROUND_TRUTH.md` (SPEC 4.4.6): what a run did, in words, for the person checking the SIEM.

The file is made only from the scenario, the environment, the seed and what the run wrote, so two
runs with the same scenario and seed write the same bytes (no run time in it). Payloads are not
repeated: activities are summarised by type, endpoints, ports and CVE, never by URL, user agent
or command line.

Sections: scenario, timeline of steps and red herrings, red herrings (with their notes),
detection alerts, background, synthetic signatures, warnings.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from synthlog.models.environment import EnvironmentFile
from synthlog.profiles.loader import LoadedProfile
from synthlog.scenario.activity import Endpoint
from synthlog.scenario.backfill import BackfillStats
from synthlog.scenario.realtime import Schedule, format_speed, wall_seconds_text
from synthlog.scenario.schema import Scenario, Step

MAX_IDS = 12  # event ids listed per synthetic entry before "and N more"


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _utc(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S") + "Z"


def _zone(env: EnvironmentFile) -> tuple[str, ZoneInfo | None]:
    name = env.org.timezone
    if not name or name.upper() == "UTC":
        return "UTC", None
    try:
        return name, ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return "UTC", None


def _local(moment: datetime, zone: ZoneInfo | None) -> str:
    if zone is None:
        return _utc(moment)
    local = moment.astimezone(zone)
    return local.strftime("%Y-%m-%d %H:%M:%S %z")


def _endpoint(value: Endpoint) -> str:
    return value.host if value.host is not None else str(value.ip)


def _base(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def summarize(activity: Any) -> str:
    """One activity in words: type, who and where; no URL, user agent or command line."""
    kind = activity.type
    if kind in ("net.connection", "net.exploit"):
        text = f"{kind} {_endpoint(activity.src)} -> {_endpoint(activity.dst)}:{activity.port}"
        if getattr(activity, "cve", None):
            text += f" ({activity.cve})"
        text += f", {activity.outcome}"
    elif kind == "auth.logon":
        text = f"{kind} {activity.outcome} of {activity.user} on {activity.host}"
    elif kind == "account.change":
        text = f"{kind} {activity.action} {activity.target} on {activity.host} by {activity.actor}"
    elif kind == "host.process":
        text = f"{kind} {_base(activity.image)} on {activity.host}"
        if activity.user:
            text += f" by {activity.user}"
    elif kind == "host.network":
        text = (
            f"{kind} {_base(activity.process)} on {activity.host} -> "
            f"{_endpoint(activity.dst)}:{activity.port}"
        )
    else:  # host.file
        text = f"{kind} {activity.action} by {_base(activity.process)} on {activity.host}"
    if activity.count > 1:
        text += f" x{activity.count}"
    return text


def _expect(moment: Step) -> str:
    parts = []
    for e in moment.expect:
        text = f"{e.siem} rule {e.rule_id}"
        parts.append(f"{text} ({e.note})" if e.note else text)
    return "; ".join(parts) or "-"


def _entry(profiles: Mapping[str, LoadedProfile], profile: str, pool: str, label: str) -> str:
    """`name (id)` of a pool entry, as far as the profile says."""
    loaded = profiles.get(profile)
    for item in loaded.profile.pools.get(pool, []) if loaded else []:
        if item.label != label:
            continue
        extra = item.model_extra or {}
        name = next((extra[k] for k in ("name", "model", "threatid") if k in extra), label)
        return f"{name} (id {extra['id']})" if "id" in extra else str(name)
    return label


def _ids(ids: list[str]) -> str:
    shown = ", ".join(ids[:MAX_IDS])
    return shown if len(ids) <= MAX_IDS else f"{shown} and {len(ids) - MAX_IDS} more"


def render(
    *,
    scenario: Scenario,
    environment: EnvironmentFile,
    seed: int,
    stats: BackfillStats,
    background: list[dict[str, Any]],
    profiles: Mapping[str, LoadedProfile],
    warnings: list[str],
    interrupted: bool = False,
    schedule: Schedule | None = None,
    interrupted_at: datetime | None = None,
) -> str:
    """With a `schedule` (realtime) every time is the scheduled wall time, not the scenario's."""
    zone_name, zone = _zone(environment)

    def when(moment: datetime) -> datetime:
        return moment if schedule is None else schedule.wall(moment)

    wall_note = ""
    if schedule is not None:
        wall = wall_seconds_text(schedule.wall_duration(scenario.duration_seconds))
        wall_note = f" of scenario time, {wall} of wall time"
    start = when(scenario.start)
    end = when(scenario.start + scenario.duration_delta)
    counts = ", ".join(f"{n} {label}" for label, n in sorted(stats.by_label.items())) or "none"
    lines = [f"# Ground truth: {scenario.id}", ""]
    if scenario.description:
        lines += [scenario.description.strip(), ""]
    if interrupted:
        text = "The run was interrupted"
        if interrupted_at is not None:
            text += f" at scenario time {_utc(interrupted_at)}"
        lines += [f"{text}; what follows covers the lines sent so far.", ""]
    lines += [
        "## Scenario",
        "",
        f"- Scenario: `{scenario.id}`",
        f"- Environment: `{environment.id}`",
        f"- Seed: {seed}",
    ]
    if schedule is not None:
        lines += [
            "- Mode: realtime",
            f"- Speed: {format_speed(schedule.speed)}",
            f"- t0: {_utc(schedule.t0)} (scenario time {_utc(schedule.origin)} plays at t0; "
            "all times below are scheduled wall-clock times)",
        ]
    lines += [
        f"- Start: {_utc(start)} ({_local(start, zone)}, {zone_name})",
        f"- End: {_utc(end)} ({_local(end, zone)}, {zone_name})",
        f"- Duration: {scenario.duration}{wall_note}",
        f"- Log lines: {stats.total} ({counts})",
        "",
    ]

    moments: list[tuple[str, Any]] = [("attack", m) for m in scenario.steps] + [
        ("benign", m) for m in scenario.red_herrings
    ]
    moments.sort(key=lambda pair: pair[1].at_seconds)  # stable: steps first at the same time
    lines += [
        "## Timeline",
        "",
        "Steps (attack) and red herrings (benign). Times are the scheduled start of each; "
        f"local time is {zone_name}. Event ids point into `manifest.jsonl`.",
        "",
        "| Time (UTC) | Local | Id | Label | MITRE | Activity | Observed by | Events | Expect |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for label, moment in moments:
        at = when(scenario.start + timedelta(seconds=moment.at_seconds))
        trace = stats.traces.get(moment.id)
        events = "-"
        observers = "-"
        if trace is not None:
            events = (
                trace.first
                if trace.first == trace.last
                else f"{trace.first} to {trace.last} ({trace.lines} lines)"
            )
            observers = ", ".join(sorted(trace.observers))
        activity = "; ".join(summarize(a) for a in moment.activities)
        if moment.raw:
            activity += ("; " if activity else "") + f"raw lines on {', '.join(sorted(moment.raw))}"
        row = (
            _utc(at),
            _local(at, zone),
            f"`{moment.id}`",
            label,
            ", ".join(moment.mitre) or "-",
            activity,
            observers,
            events,
            _expect(moment) if label == "attack" else "-",
        )
        lines.append("| " + " | ".join(_cell(c) for c in row) + " |")
    lines.append("")

    lines += ["## Red herrings", ""]
    if scenario.red_herrings:
        lines += [
            "These look suspicious and are not attacks. Alerts on them are false positives of "
            "the scenario, not detections; every one of their lines is labelled `benign`.",
            "",
        ]
        for herring in scenario.red_herrings:
            at = when(scenario.start + timedelta(seconds=herring.at_seconds))
            lines.append(f"- `{herring.id}` at {_utc(at)}: {herring.note}")
    else:
        lines.append("None.")
    lines.append("")

    lines += ["## Detection alerts", ""]
    if stats.alerts:
        lines += [
            "Alerts from EDR/XDR products that the scenario asks for with `detect`; "
            "one per activity.",
            "",
            "| Event | Step | Raised by | Profile | Model |",
            "|---|---|---|---|---|",
        ]
        models = {
            moment.id: [
                f"{name}: {model}"
                for a in moment.activities
                for name, model in (a.detect or {}).items()
            ]
            for moment in scenario.steps
        }
        for event_id, step, observer, profile in stats.alerts:
            row = (event_id, f"`{step}`", observer, profile, "; ".join(models.get(step, [])) or "-")
            lines.append("| " + " | ".join(_cell(c) for c in row) + " |")
    else:
        lines.append("None.")
    lines.append("")

    lines += ["## Background", ""]
    if background:
        lines += [
            "Noise at a rate, from the environment. Every line is labelled `background` with no "
            "step. Expected is the integral of the rate over the run; the measured rate is "
            "events divided by the duration.",
            *(
                [
                    "",
                    f"The run is sped up {format_speed(schedule.speed)}: in wall-clock time "
                    f"every rate is {format_speed(schedule.speed)} its written value. Expected "
                    "and measured are per second of scenario time.",
                ]
                if schedule is not None
                else []
            ),
            "",
            "| Item | Activity | Pattern | Requested | Expected | Events | Measured |",
            "|---|---|---|---|---|---|---|",
        ]
        for entry in background:
            if entry["skipped"]:
                measured, events = "skipped", "0"
            else:
                events = str(entry["events"])
                measured = f"{entry['measured_rate_per_second'] * 60:.3f}/min"
            row = (
                entry["item"],
                entry["activity"],
                entry["pattern"],
                entry["rate"],
                f"{entry['expected_events']:.1f}",
                events,
                measured,
            )
            lines.append("| " + " | ".join(_cell(c) for c in row) + " |")
    else:
        lines.append("None.")
    lines.append("")

    lines += ["## Synthetic signatures", ""]
    if stats.synthetic_events:
        grouped: dict[tuple[str, str, str], list[str]] = {}
        for event_id, profile, pool, label in stats.synthetic_events:
            grouped.setdefault((profile, pool, label), []).append(event_id)
        lines += [
            "These events used pool entries invented by synthlog (`synthetic: true`), not "
            "taken from a real vendor sample. SIEM rules that match the real vendor signature "
            "will not fire for them, so a missing alert on these events is not a miss.",
            "",
        ]
        for (profile, pool, label), ids in sorted(grouped.items()):
            name = _entry(profiles, profile, pool, label)
            lines.append(f"- {profile}, pool `{pool}`, entry {name}: {_ids(ids)}")
    else:
        lines.append("No event used a synthetic pool entry.")
    lines.append("")

    lines += ["## Warnings", ""]
    lines += [f"- {w}" for w in warnings] if warnings else ["None."]
    lines.append("")
    return "\n".join(lines)


def write(path: Path, **kwargs: Any) -> None:
    path.write_text(render(**kwargs), encoding="utf-8", newline="\n")
