"""`synthlog scenario` commands."""

from __future__ import annotations

import typer

from synthlog.cli.output import render_issues_text, run_service
from synthlog.models.scenario import ScenarioCheckResult
from synthlog.services import scenario as service

scenario_app = typer.Typer(help="Check scenario files (SPEC 4.4.4).", no_args_is_help=True)

_HEADER = ("step", "#", "activity", "observer", "profile", "event type", "outcome")


def _table(rows: list[tuple[str, ...]]) -> list[str]:
    widths = [max(len(row[i]) for row in rows) for i in range(len(_HEADER))]
    return [
        "  ".join(cell.ljust(w) for cell, w in zip(row, widths, strict=True)).rstrip()
        for row in rows
    ]


def _text(result: ScenarioCheckResult) -> str:
    c = result.counts
    lines = [
        f"ok: {result.source}",
        f"id: {result.id}",
        f"environment: {result.environment}",
        f"start: {result.start}, duration: {result.duration}",
        f"steps: {c.steps}, red herrings: {c.red_herrings}, background: {c.background}, "
        f"activities: {c.activities}",
        "",
        "routing:",
    ]
    rows: list[tuple[str, ...]] = [_HEADER]
    for r in result.routing:
        step = r.id if r.label == "attack" else f"{r.id} [{r.label}]"
        activity = r.type if r.count == 1 else f"{r.type} x{r.count}"
        rows.append(
            (
                step,
                str(r.index),
                activity,
                r.observer or "(none)",
                r.profile or "-",
                r.event_type or "-",
                r.outcome or "-",
            )
        )
    lines += [f"  {line}" for line in _table(rows)]
    if result.background:
        lines += ["", "background:"]
        for b in result.background:
            note = "skipped" if b.skipped else f"about {b.expected_events} events"
            lines.append(f"  {b.item}  {b.activity}  {b.rate} {b.pattern}  {note}")
            lines += [f"       {o}" for o in b.observers]
    lines += [f"warning: {w}" for w in result.warnings]
    return "\n".join(lines)


@scenario_app.command("check")
def check(
    ctx: typer.Context,
    scenario: str = typer.Argument(
        ...,
        metavar="PATH",
        help="Scenario file (path) or a name in the workspace's scenarios/ folder.",
    ),
    env: str | None = typer.Option(
        None,
        "--env",
        metavar="NAME|PATH",
        help="Check against this environment (a name in environments/ or a file) instead of "
        "the one the scenario names.",
    ),
    allow_draft: bool = typer.Option(
        False,
        "--allow-draft",
        help="Also route through profiles that are not approved (or changed since approval).",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit a JSON document on stdout."),
) -> None:
    """Validate a scenario against its environment and show which device records each activity.

    Prints the routing table, then warnings: activities nobody records, countries on private or
    documentation addresses, CVEs without a signature entry, and unverified or synthetic ones.
    Exit 1 when the scenario is invalid or names a host, device or segment the environment lacks.
    """
    ws = (ctx.obj or {}).get("workspace")
    run_service(
        lambda: service.check(scenario, env=env, workspace=ws, allow_draft=allow_draft),
        as_json=as_json,
        text=_text,
        error_text=render_issues_text,
    )
