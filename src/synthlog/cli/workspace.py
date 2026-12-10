"""`synthlog workspace` commands."""

from __future__ import annotations

import typer

from synthlog.cli.output import render_text, run_service
from synthlog.models.workspace import WorkspaceCopyResult, WorkspaceList, WorkspaceShow
from synthlog.services import workspace as service

workspace_app = typer.Typer(help="Manage workspaces.", no_args_is_help=True)

_JSON = typer.Option(False, "--json", help="Emit a JSON document on stdout.")


@workspace_app.command("init")
def init(
    name: str = typer.Argument(..., help="Workspace name (lowercase letters, digits, - and _)."),
    path: str | None = typer.Option(None, "--path", help="Create the workspace here."),
    description: str = typer.Option("", "--description", help="Short description."),
    source: str | None = typer.Option(
        None,
        "--from",
        help="Copy a registered workspace or a folder with synthlog.yaml (never its runs/).",
    ),
    as_json: bool = _JSON,
) -> None:
    """Create and register a new workspace, empty or copied from another one."""
    run_service(
        lambda: service.init(name, path, description, source),
        as_json=as_json,
        text=_init_text,
    )


@workspace_app.command("list")
def list_(as_json: bool = _JSON) -> None:
    """List registered workspaces."""
    run_service(service.list_workspaces, as_json=as_json, text=_list_text)


@workspace_app.command("forget")
def forget(name: str = typer.Argument(...), as_json: bool = _JSON) -> None:
    """Unregister a workspace (its files are kept)."""
    run_service(lambda: service.forget(name), as_json=as_json)


@workspace_app.command("current")
def current(ctx: typer.Context, as_json: bool = _JSON) -> None:
    """Show the active workspace (creates 'default' on first use)."""
    value = (ctx.obj or {}).get("workspace")
    run_service(lambda: service.current(value), as_json=as_json, scoped=True, workspace=value)


@workspace_app.command("show")
def show(
    ctx: typer.Context,
    name: str | None = typer.Argument(None, help="Registered name or path; default: active one."),
    runs: int = typer.Option(5, "--runs", help="How many recent runs to list."),
    as_json: bool = _JSON,
) -> None:
    """Show a workspace: environments, streams, scenarios, overrides, profile changes, runs."""
    value = name or (ctx.obj or {}).get("workspace")
    run_service(
        lambda: service.show(value, runs),
        as_json=as_json,
        scoped=True,
        workspace=value,
        text=_show_text,
    )


def _list_text(result: WorkspaceList) -> str:
    lines = [f"home: {result.home}"]
    for w in result.workspaces:
        state = f"last run {w.last_run_at or 'never'}" if w.exists else "MISSING"
        lines.append(f"{w.name}  {state}  {w.path}")
        if w.description:
            lines.append(f"  {w.description}")
    return "\n".join(lines)


def _init_text(result: object) -> str:
    if not isinstance(result, WorkspaceCopyResult):
        return render_text(result)  # type: ignore[arg-type]
    lines = [
        f"created: {result.name} ({result.path})",
        f"copied from: {result.source}",
        f"files copied: {len(result.copied)} (runs/ is never copied)",
    ]
    lines += [f"skipped: {item}" for item in result.skipped]
    return "\n".join(lines)


def _show_text(result: WorkspaceShow) -> str:  # noqa: C901 (a flat list of sections)
    out = [f"{result.name}  {result.path}"]
    if result.description:
        out.append(f"  {result.description}")
    out.append("environments:")
    for env in result.environments:
        out.append(f"  {env.file}" + (f"  ERROR: {env.error}" if env.error else f"  ({env.id})"))
        for dev in env.devices:
            ip = f"  {dev.source_ip}" if dev.source_ip else ""
            out.append(f"    device {dev.id}  {dev.profile_family or '-'}{ip}")
        for host in env.hosts:
            agents = f"  agents: {', '.join(host.agents)}" if host.agents else ""
            out.append(f"    host {host.name}  {host.ip or '-'}{agents}")
    if not result.environments:
        out.append("  (none)")
    out.append("streams:")
    for stream in result.streams:
        out.append(
            f"  {stream.id or stream.file}" + (f"  ERROR: {stream.error}" if stream.error else "")
        )
    if not result.streams:
        out.append("  (none)")
    out.append("scenarios:")
    for scenario in result.scenarios:
        tail = f"  ERROR: {scenario.error}" if scenario.error else f"  env: {scenario.environment}"
        out.append(f"  {scenario.id or scenario.file}{tail}")
    if not result.scenarios:
        out.append("  (none)")
    out.append("defaults.products:")
    out += [f"  {k}: {v}" for k, v in result.defaults.products.items()] or ["  (none)"]
    out.append("targets:")
    out += [f"  @{k}: {v}" for k, v in result.targets.items()] or ["  (none)"]
    out.append("override profiles:")
    for item in result.overrides:
        note = "  (shadows library)" if item.shadows_library else ""
        out.append(f"  {item.id}  rev {item.revision}  {item.status}{note}")
    out += [f"  INVALID {line}" for line in result.profile_errors]
    if not result.overrides and not result.profile_errors:
        out.append("  (none)")
    out.append(f"profiles changed since their last run ({result.profiles_used} used):")
    for change in result.profile_changes:
        if change.state == "missing":
            out.append(f"  {change.id}  MISSING (rev {change.old_revision}, run {change.run_id})")
        else:
            out.append(
                f"  {change.id}  changed: rev {change.old_revision} -> {change.new_revision}"
                f" ({change.old_source} -> {change.new_source}, run {change.run_id})"
            )
    if not result.profile_changes:
        out.append("  (none)")
    out.append(f"runs (last {len(result.runs)} of {result.runs_total}):")
    for run in result.runs:
        lines = "?" if run.lines is None else str(run.lines)
        out.append(
            f"  {run.run_id}  {run.kind}  {run.subject or '-'}  {run.time or '-'}  "
            f"{run.sink or '-'}  {lines} line(s)  {run.status}"
        )
        out += [f"    error: {e}" for e in run.errors]
    if not result.runs:
        out.append("  (none)")
    return "\n".join(out)
