"""`synthlog replay` command."""

from __future__ import annotations

import typer

from synthlog.cli.fire import OUT_HELP, _identity_lines
from synthlog.cli.output import run_service
from synthlog.models.replay import ReplayDryRunResult, ReplayResult
from synthlog.services import replay as service


def _retime_text(retime: dict) -> str:
    if retime["mode"] == "off":
        return "off (lines unchanged)"
    shift = retime.get("delta_seconds")
    text = retime["mode"] if retime.get("target") is None else f"{retime['target']}"
    if shift is not None:
        text += f", shift {shift:+d}s"
    if retime.get("loop_period_seconds"):
        text += f", +{retime['loop_period_seconds']}s per loop"
    return text


def _text(result: ReplayResult) -> str:
    lines = [
        f"run: {result.run_id}",
        f"run dir: {result.run_dir}",
        f"source: {result.source} ({result.lines} line(s))",
        f"events: {result.events}",
        f"loops: {result.loops}",
        f"retime: {_retime_text(result.retime)}",
    ]
    if result.profile:
        lines.append(f"profile: {result.profile}")
    if result.not_retimed:
        lines.append(f"not retimed: {result.not_retimed} line(s)")
    name = f" (@{result.target_name})" if result.target_name else ""
    lines.append(f"sink: {result.sink}{name}")
    lines += [f"output: {path}" for path in result.outputs if path != "-"]
    if result.pacing:
        p = result.pacing
        if p["complete_windows"]:
            lines.append(
                f"eps: mean {p['mean_eps']} (min {p['min_eps']}, max {p['max_eps']}) over "
                f"{p['complete_windows']} full {p['window_seconds']}s window(s); "
                f"{p['outside_tolerance']} outside +/-{p['tolerance_pct']:g}% of target"
            )
        else:
            lines.append(f"eps: run shorter than one {p['window_seconds']}s window")
        lag = p["lag"]
        lines.append(f"lag: max {lag['max_seconds']}s, dropped {lag['dropped_events']} event(s)")
    if result.identity != "default":
        lines.append(f"identity: {result.identity}")
    lines += [f"warning: {w}" for w in result.warnings]
    if result.interrupted:
        lines.append("interrupted: stopped with Ctrl+C")
    return "\n".join(lines)


def _dry_text(result: ReplayDryRunResult) -> str:
    plan = result.plan
    target = plan.target + (f" (@{plan.target_name})" if plan.target_name else "")
    lines = [
        "dry run: nothing was sent or written",
        f"target: {target}",
        f"source: {plan.source} ({plan.lines} line(s))",
    ]
    if plan.profile:
        prof = plan.profile
        lines.append(f"profile: {prof.id} (revision {prof.revision}, {prof.status})")
        lines.append(f"representation: {plan.representation or 'none (lines unchanged)'}")
    lines += _identity_lines(plan.identity)
    lines.append(f"retime: {_retime_text(plan.retime)}")
    if plan.not_retimed:
        lines.append(f"not retimed: {plan.not_retimed} line(s) would be sent unchanged")
    limit = "" if plan.count is None else f", at most {plan.count} line(s)"
    lines.append(f"loop: {'yes' if plan.loop else 'no'}{limit}")
    if plan.pacing:
        p = plan.pacing
        span = "" if p.duration_seconds is None else f", at most {p.duration_seconds:g}s"
        lines.append(f"realtime: {p.rate:g} lines/s{span}; {p.events} line(s)")
    lines.append(f"samples ({len(result.samples)}):")
    lines += [f"  {line}" for line in result.samples]
    return "\n".join(lines)


def replay(
    ctx: typer.Context,
    source: str = typer.Argument(..., help="A log file, or a sample ref (see 'samples resolve')."),
    profile: str | None = typer.Option(
        None,
        "--profile",
        help="Profile of the log type: says where the time fields are (needed for --retime "
        "now|<time>) and is checked for approval like fire.",
    ),
    retime: str | None = typer.Option(
        None,
        "--retime",
        help="off: send lines unchanged (default without --profile); now or an ISO 8601 time: "
        "move every time field by the same shift so the first line gets that time (default "
        "with --profile: now).",
    ),
    loop: bool = typer.Option(
        False,
        "--loop",
        help="Send the file again and again. Needs --count, or --rate with --count/--duration. "
        "With a retime every pass is later than the one before.",
    ),
    rate: str | None = typer.Option(
        None,
        "--rate",
        help="Realtime: send paced in wall-clock time, e.g. 500/s, 30000/m or 200 (per second). "
        "Ctrl+C stops cleanly (exit 130, run.json written).",
    ),
    count: int | None = typer.Option(
        None, "--count", "-n", help="Send at most this many lines (counting every pass)."
    ),
    duration: str | None = typer.Option(
        None, "--duration", help="Realtime run length, e.g. 30s, 30m, 2h. Needs --rate."
    ),
    representation: str | None = typer.Option(
        None,
        "--representation",
        help="Profile representation of the lines (default: the first one that parses).",
    ),
    out: str = typer.Option("-", "--out", help=OUT_HELP),
    identity: str = typer.Option(
        "default",
        "--identity",
        help="default (sent from this machine) or bind (from the source_ip of the --profile "
        "device; the address must exist on this machine, see doctor --identity).",
    ),
    env: str | None = typer.Option(
        None, "--env", help="Environment file whose devices[].source_ip replace the lab default."
    ),
    allow_draft: bool = typer.Option(
        False, "--allow-draft", help="Also use profiles that are not approved."
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Show the plan and the first lines; send and write nothing."
    ),
    samples: int = typer.Option(3, "--samples", help="Lines shown by --dry-run."),
    as_json: bool = typer.Option(False, "--json", help="Emit the summary as a JSON document."),
) -> None:
    """Send the lines of an existing log file again, optionally moved to a new time."""
    ws = (ctx.obj or {}).get("workspace")
    common = {
        "profile_id": profile,
        "retime": retime,
        "loop": loop,
        "rate": rate,
        "count": count,
        "duration": duration,
        "representation": representation,
        "out": out,
        "identity": identity,
        "env": env,
        "allow_draft": allow_draft,
        "workspace": ws,
    }
    if dry_run:
        run_service(
            lambda: service.dry_run(source, samples=samples, **common),  # type: ignore[arg-type]
            as_json=as_json,
            scoped=True,
            workspace=ws,
            text=_dry_text,
        )
        return
    result = run_service(
        lambda: service.replay(source, **common),  # type: ignore[arg-type]
        as_json=as_json,
        scoped=True,
        workspace=ws,
        text=_text,
        to_stderr=out == "-",  # stdout carries the log lines only
    )
    if result.not_retimed:
        typer.echo(
            f"warning: {result.not_retimed} of {result.events} line(s) had no time field that "
            "could be read with this profile and were sent unchanged",
            err=True,
        )
