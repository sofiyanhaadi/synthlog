"""`synthlog workspace` commands."""

from __future__ import annotations

import typer

from synthlog.cli.output import run_service
from synthlog.services import workspace as service

workspace_app = typer.Typer(help="Manage workspaces.", no_args_is_help=True)

_JSON = typer.Option(False, "--json", help="Emit a JSON document on stdout.")


@workspace_app.command("init")
def init(
    name: str = typer.Argument(..., help="Workspace name (lowercase letters, digits, - and _)."),
    path: str | None = typer.Option(None, "--path", help="Create the workspace here."),
    description: str = typer.Option("", "--description", help="Short description."),
    as_json: bool = _JSON,
) -> None:
    """Create and register a new workspace."""
    run_service(lambda: service.init(name, path, description), as_json=as_json)


@workspace_app.command("list")
def list_(as_json: bool = _JSON) -> None:
    """List registered workspaces."""
    run_service(service.list_workspaces, as_json=as_json)


@workspace_app.command("forget")
def forget(name: str = typer.Argument(...), as_json: bool = _JSON) -> None:
    """Unregister a workspace (its files are kept)."""
    run_service(lambda: service.forget(name), as_json=as_json)


@workspace_app.command("current")
def current(ctx: typer.Context, as_json: bool = _JSON) -> None:
    """Show the active workspace (creates 'default' on first use)."""
    value = (ctx.obj or {}).get("workspace")
    run_service(lambda: service.current(value), as_json=as_json, scoped=True, workspace=value)
