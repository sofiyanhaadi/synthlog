"""`synthlog run` command."""

from __future__ import annotations

import typer

from synthlog.cli.fire import OUT_HELP
from synthlog.cli.output import run_service
from synthlog.models.fire import synthetic_summary
from synthlog.models.run import RunResult
from synthlog.services import run as service


def _text(result: RunResult) -> str:
    lines = [
        f"run: {result.run_id}",
        f"run dir: {result.run_dir}",
        f"scenario: {result.scenario} (mode {result.mode}, seed {result.seed})",
        f"events: {result.events}",
    ]
    lines += [f"  {name}: {n}" for name, n in sorted(result.by_device.items())]
    name = f" (@{result.target_name})" if result.target_name else ""
    if result.realtime:
        rt = result.realtime
        lines.append(f"speed: {result.speed:g}x, t0: {result.t0}")
        lines.append(
            f"lateness: max {rt['max_lateness_ms']} ms, mean {rt['mean_lateness_ms']:.1f} ms, "
            f"p99 {rt['p99_lateness_ms']} ms, over 1 s: {rt['late_over_1s']}"
        )
    lines.append(f"sink: {result.sink}{name}")
    lines += [f"output: {path}" for path in result.outputs]
    if result.synthetic:
        lines.append(synthetic_summary(result.synthetic))
    lines += [f"warning: {w}" for w in result.warnings]
    if result.interrupted:
        lines.append("interrupted: stopped with Ctrl+C")
    return "\n".join(lines)


def run(
    ctx: typer.Context,
    scenario: str = typer.Argument(
        ...,
        metavar="SCENARIO",
        help="Scenario file (path) or a name in the workspace's scenarios/ folder.",
    ),
    mode: str = typer.Option(
        "backfill",
        "--mode",
        help="backfill: render the whole timeline now, with the scenario's own times. "
        "realtime: play the timeline in wall-clock time, starting at the next whole second "
        "(t0), ignoring the scenario's start; each line carries its scheduled time, and "
        "its lateness is recorded in manifest.jsonl and run.json.",
    ),
    speed: str | None = typer.Option(
        None,
        "--speed",
        metavar="Nx",
        help="Realtime only: how much faster than the scenario's clock to play, such as 10x, "
        "1x (the default) or 0.5x; more than 0 and at most 1000x. Every time shrinks by this "
        "factor, background noise included, so its rate in wall-clock time is the written "
        "rate times the speed.",
    ),
    out: str | None = typer.Option(
        None,
        "--out",
        help="Where the log lines go. Default 'file:': logs/<device>.log in the run bundle. "
        + OUT_HELP,
    ),
    env: str | None = typer.Option(
        None,
        "--env",
        metavar="NAME|PATH",
        help="Run against this environment (a name in environments/ or a file) instead of "
        "the one the scenario names.",
    ),
    seed: int | None = typer.Option(
        None, "--seed", help="Random seed (default: the scenario's own seed)."
    ),
    allow_draft: bool = typer.Option(
        False, "--allow-draft", help="Also use profiles that are not approved."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the summary as a JSON document."),
) -> None:
    """Run a scenario and write its bundle under the workspace's runs/ folder.

    The bundle holds logs/ (file sink), manifest.jsonl (one line per log line, never sent
    to a SIEM), scenario.resolved.yaml and run.json. Same scenario and seed give the same
    bundle, apart from the run time in run.json. A realtime run is not byte-identical: its
    times and lateness depend on when it starts. Ctrl+C stops it cleanly (exit 130) and run.json
    gets status interrupted.
    """
    ws = (ctx.obj or {}).get("workspace")
    run_service(
        lambda: service.run(
            scenario,
            mode=mode,
            speed=speed,
            out=out,
            env=env,
            seed=seed,
            allow_draft=allow_draft,
            workspace=ws,
        ),
        as_json=as_json,
        scoped=True,
        workspace=ws,
        text=_text,
        to_stderr=out == "-",
    )
