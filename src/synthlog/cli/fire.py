"""`synthlog fire` command."""

from __future__ import annotations

import typer

from synthlog.cli.output import run_service
from synthlog.errors import InputError
from synthlog.models.fire import (
    DryRunResult,
    FirePlan,
    FireResult,
    StreamDryRunResult,
    StreamFireResult,
    StreamPlan,
    synthetic_summary,
)
from synthlog.models.identity import IdentityPlan
from synthlog.services import fire as service
from synthlog.services import stream as stream_service

OUT_HELP = (
    "'-' for stdout, 'file:<dir>', 'syslog://host:port?proto=udp|tcp' (tcp also takes "
    "&framing=lf|octet), 'http(s)://host:port/path' (NDJSON; &batch=N, &token_env=NAME), "
    "'wazuh-agent://host:port' (as a registered Wazuh agent; ?key_env=NAME or ?key_file=PATH) "
    "or '@name' from synthlog.yaml targets."
)
_EVENT = typer.Option(
    None,
    "--event",
    help="Lock the event type. One profile: --event <event type>. A stream: "
    "--event <profile id>:<event type> (repeat for more profiles).",
)


def _text(result: FireResult) -> str:
    lines = [f"run: {result.run_id}", f"run dir: {result.run_dir}", f"events: {result.events}"]
    if isinstance(result, StreamFireResult):
        lines.insert(2, f"stream: {result.stream}")
        lines += [f"  {name}: {n}" for name, n in result.by_source.items()]
    lines += [f"  {name}: {n}" for name, n in sorted(result.by_event_type.items())]
    if result.edge_case_events is not None:
        lines.append(f"edge cases: {result.edge_case_events} event(s)")
    if result.synthetic:
        lines.append(synthetic_summary(result.synthetic))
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


def _identity_lines(identity: IdentityPlan) -> list[str]:
    if identity.mode == "default":
        return []
    lines = [f"identity: {identity.mode}" + ("" if identity.applied else " (no effect: sink)")]
    for d in identity.devices:
        state = "" if d.local is None else (" (local)" if d.local else " (NOT local)")
        lines.append(f"  {d.hostname} ({d.id}) sends from {d.source_ip}{state}")
    return lines


def _pacing_line(plan: FirePlan | StreamPlan) -> list[str]:
    p = plan.pacing
    if p is None:
        return []
    limit = "" if p.duration_seconds is None else f", at most {p.duration_seconds:g}s"
    return [f"realtime: {p.rate:g} events/s, pattern {p.pattern}{limit}; {p.events} event(s)"]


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
        *_identity_lines(plan.identity),
        f"events: {plan.count}  seed: {plan.seed}  interval: {plan.interval}s",
        f"start: {plan.start}",
        *_pacing_line(plan),
        f"samples ({len(result.samples)}):",
    ]
    lines += [f"  {line}" for line in result.samples]
    return "\n".join(lines)


def _stream_dry_text(result: StreamDryRunResult) -> str:
    plan = result.plan
    target = plan.target + (f" (@{plan.target_name})" if plan.target_name else "")
    lines = ["dry run: nothing was sent or written", f"target: {target}", f"stream: {plan.stream}"]
    for src in plan.sources:
        extra = f", event {src.event}" if src.event else ""
        lines.append(
            f"source: {src.label} weight {src.weight:g} ({src.share:.1%}), "
            f"{src.profile.vendor} {src.profile.product} {src.profile.log_type}, "
            f"{src.representation}{extra}"
        )
    lines += [f"device: {d.hostname} ({d.id}) source ip {d.source_ip}" for d in plan.devices]
    lines += _identity_lines(plan.identity)
    lines += [f"events: {plan.count}  seed: {plan.seed}  interval: {plan.interval}s"]
    if plan.edge_cases:
        lines.append(f"edge cases: {plan.edge_cases:g}% of events")
    lines += [f"start: {plan.start}", *_pacing_line(plan), f"samples ({len(result.samples)}):"]
    lines += [f"  {line}" for line in result.samples]
    return "\n".join(lines)


def _single_event(events: list[str] | None) -> str | None:
    if not events:
        return None
    if len(events) > 1:
        raise InputError("--event takes one event type when firing a single profile")
    return events[0]


def fire(
    ctx: typer.Context,
    profile_id: str | None = typer.Argument(
        None, help="Profile id, e.g. fortinet.fortigate.utm_ips (or use --stream)."
    ),
    stream: str | None = typer.Option(
        None,
        "--stream",
        help="A stream file (path) or the name of one in the workspace's streams/ folder: "
        "a weighted mix of profiles.",
    ),
    count: int | None = typer.Option(
        None,
        "--count",
        "-n",
        help="Number of events. With --rate the run stops at --count or --duration, "
        "whichever comes first.",
    ),
    rate: str | None = typer.Option(
        None,
        "--rate",
        help="Realtime: send paced in wall-clock time, e.g. 500/s, 30000/m or 200 (per second). "
        "Events carry the send time (--start and --interval do not apply). "
        "Needs --count or --duration. Ctrl+C stops cleanly (exit 130, run.json written).",
    ),
    duration: str | None = typer.Option(
        None, "--duration", help="Realtime run length, e.g. 30s, 30m, 2h. Needs --rate."
    ),
    pattern: str | None = typer.Option(
        None,
        "--pattern",
        help="Rate pattern around --rate: steady (default), burst (5x for 10 s every minute) "
        "or diurnal (24 h sine, --rate is the mean).",
    ),
    seed: int | None = typer.Option(
        None, "--seed", help="Random seed (same seed, same output). Default: the stream's, or 1."
    ),
    start: str | None = typer.Option(
        None, "--start", help="ISO 8601 time of the first event (default: now, UTC)."
    ),
    interval: float = typer.Option(1.0, "--interval", help="Seconds between events."),
    representation: str | None = typer.Option(
        None, "--representation", help="Profile representation (default: the primary format)."
    ),
    event: list[str] | None = _EVENT,
    edge_cases: str | None = typer.Option(
        None,
        "--edge-cases",
        help="Percent of events that carry a value from the profile's edge_cases, e.g. 5%.",
    ),
    out: str = typer.Option("-", "--out", help=OUT_HELP),
    identity: str = typer.Option(
        "default",
        "--identity",
        help="Who the SIEM sees as sender: default (this machine) or bind (each device from "
        "its own source_ip; the addresses must exist on this machine, see doctor --identity). "
        "Only syslog and http sinks.",
    ),
    env: str | None = typer.Option(
        None,
        "--env",
        help="Environment file whose devices[].source_ip replace the lab default addresses.",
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
    """Render synthetic log lines from one profile, or a weighted stream, and send them."""
    ws = (ctx.obj or {}).get("workspace")
    if (profile_id is None) == (stream is None):
        run_service(_need_one, as_json=as_json, to_stderr=True)
        return
    if stream is not None:
        _fire_stream(
            ctx,
            stream,
            count=count,
            rate=rate,
            duration=duration,
            pattern=pattern,
            seed=seed,
            start=start,
            interval=interval,
            representation=representation,
            out=out,
            identity=identity,
            env=env,
            allow_draft=allow_draft,
            dry_run=dry_run,
            samples=samples,
            events=event or [],
            edge_cases=edge_cases,
            as_json=as_json,
        )
        return
    assert profile_id is not None
    if dry_run:
        run_service(
            lambda: service.dry_run(
                profile_id,
                count=count,
                rate=rate,
                duration=duration,
                pattern=pattern,
                seed=1 if seed is None else seed,
                start=start,
                interval=interval,
                representation=representation,
                out=out,
                allow_draft=allow_draft,
                samples=samples,
                workspace=ws,
                event=_single_event(event),
                edge_cases=edge_cases,
                identity=identity,
                env=env,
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
            rate=rate,
            duration=duration,
            pattern=pattern,
            seed=1 if seed is None else seed,
            start=start,
            interval=interval,
            representation=representation,
            out=out,
            allow_draft=allow_draft,
            workspace=ws,
            event=_single_event(event),
            edge_cases=edge_cases,
            identity=identity,
            env=env,
        ),
        as_json=as_json,
        scoped=True,
        workspace=ws,
        text=_text,
        to_stderr=out == "-",  # stdout carries the log lines only
    )


def _need_one() -> FireResult:
    raise InputError("give either a profile id or --stream <file|name>, not both and not neither")


def _fire_stream(
    ctx: typer.Context,
    stream: str,
    *,
    count: int | None,
    rate: str | None,
    duration: str | None,
    pattern: str | None,
    seed: int | None,
    start: str | None,
    interval: float,
    representation: str | None,
    out: str,
    identity: str,
    env: str | None,
    allow_draft: bool,
    dry_run: bool,
    samples: int,
    events: list[str],
    edge_cases: str | None,
    as_json: bool,
) -> None:
    ws = (ctx.obj or {}).get("workspace")
    common = {
        "count": count,
        "rate": rate,
        "duration": duration,
        "pattern": pattern,
        "seed": seed,
        "start": start,
        "interval": interval,
        "representation": representation,
        "out": out,
        "identity": identity,
        "env": env,
        "allow_draft": allow_draft,
        "workspace": ws,
        "events": events,
        "edge_cases": edge_cases,
    }
    if dry_run:
        run_service(
            lambda: stream_service.dry_run_stream(stream, samples=samples, **common),
            as_json=as_json,
            scoped=True,
            workspace=ws,
            text=_stream_dry_text,
        )
        return
    run_service(
        lambda: stream_service.fire_stream(stream, **common),
        as_json=as_json,
        scoped=True,
        workspace=ws,
        text=_text,
        to_stderr=out == "-",
    )
