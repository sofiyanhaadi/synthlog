"""`synthlog fire` command."""

from __future__ import annotations

import typer

from synthlog.cli.output import run_service
from synthlog.models.fire import DryRunResult, FireResult
from synthlog.services import fire as service


def _text(result: FireResult) -> str:
    lines = [f"run: {result.run_id}", f"run dir: {result.run_dir}", f"events: {result.events}"]
    lines += [f"  {name}: {n}" for name, n in sorted(result.by_event_type.items())]
    name = f" (@{result.target_name})" if result.target_name else ""
    lines.append(f"sink: {result.sink}{name}")
    lines += [f"output: {path}" for path in result.outputs if path != "-"]
    return "\n".join(lines)


def _dry_text(result: DryRunResult) -> str:
    plan = result.plan
    prof = plan.profile
    target = plan.target + (f" (@{plan.target_name})" if plan.target_name else "")
    lines = [
        "dry run: nothing was sent or written",
        f"target: {target}",
        f"profile: {prof.id} (revision {prof.revision}, {prof.status})",
        f"vendor: {prof.vendor}  product: {prof.product}  log type: {prof.log_type}",
        f"representation: {plan.representation}",
    ]
    lines += [f"device: {d.hostname} ({d.id}) source ip {d.source_ip}" for d in plan.devices]
    lines += [
        f"events: {plan.count}  seed: {plan.seed}  interval: {plan.interval}s",
        f"start: {plan.start}",
        f"samples ({len(result.samples)}):",
    ]
    lines += [f"  {line}" for line in result.samples]
    return "\n".join(lines)


def fire(
    ctx: typer.Context,
    profile_id: str = typer.Argument(..., help="Profile id, e.g. fortinet.fortigate.utm_ips."),
    count: int = typer.Option(..., "--count", "-n", help="Number of events to render."),
    seed: int = typer.Option(1, "--seed", help="Random seed (same seed, same output)."),
    start: str | None = typer.Option(
        None, "--start", help="ISO 8601 time of the first event (default: now, UTC)."
    ),
    interval: float = typer.Option(1.0, "--interval", help="Seconds between events."),
    representation: str | None = typer.Option(
        None, "--representation", help="Profile representation (default: the primary format)."
    ),
    out: str = typer.Option(
        "-",
        "--out",
        help="'-' for stdout, 'file:<dir>', 'syslog://host:port?proto=udp|tcp' "
        "(tcp also takes &framing=lf|octet) or '@name' from synthlog.yaml targets.",
    ),
    allow_draft: bool = typer.Option(
        False, "--allow-draft", help="Also fire profiles that are not approved."
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Show the plan and sample lines; send and write nothing."
    ),
    samples: int = typer.Option(3, "--samples", help="Sample lines shown by --dry-run."),
    as_json: bool = typer.Option(False, "--json", help="Emit the summary as a JSON document."),
) -> None:
    """Render synthetic log lines from one profile and send them to a sink."""
    ws = (ctx.obj or {}).get("workspace")
    if dry_run:
        run_service(
            lambda: service.dry_run(
                profile_id,
                count=count,
                seed=seed,
                start=start,
                interval=interval,
                representation=representation,
                out=out,
                allow_draft=allow_draft,
                samples=samples,
                workspace=ws,
            ),
            as_json=as_json,
            scoped=True,
            workspace=ws,
            text=_dry_text,
        )
        return
    run_service(
        lambda: service.fire(
            profile_id,
            count=count,
            seed=seed,
            start=start,
            interval=interval,
            representation=representation,
            out=out,
            allow_draft=allow_draft,
            workspace=ws,
        ),
        as_json=as_json,
        scoped=True,
        workspace=ws,
        text=_text,
        to_stderr=out == "-",  # stdout carries the log lines only
    )
