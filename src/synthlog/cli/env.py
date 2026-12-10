"""`synthlog env` commands."""

from __future__ import annotations

import typer

from synthlog.cli.output import render_error_text, run_service
from synthlog.errors import SynthlogError
from synthlog.models.environment import EnvCheckResult
from synthlog.services import environment as service

env_app = typer.Typer(help="Check environment files (SPEC 4.4.1).", no_args_is_help=True)


def _text(result: EnvCheckResult) -> str:
    c = result.counts
    lines = [
        f"ok: {result.source}",
        f"id: {result.id or '-'}",
        f"segments: {c.segments}, hosts: {c.hosts}, users: {c.users}, devices: {c.devices}",
    ]
    lines += [f"warning: {w}" for w in result.warnings]
    return "\n".join(lines)


def _error(exc: SynthlogError) -> str:
    issues = (exc.data or {}).get("issues") or []
    if len(issues) < 2:
        return render_error_text(exc)
    return "\n".join(
        f"error: {i['message']}" + (f" (at {i['path']})" if i["path"] else "") for i in issues
    )


@env_app.command("check")
def check(
    ctx: typer.Context,
    environment: str | None = typer.Argument(
        None,
        metavar="[NAME|PATH]",
        help="Environment file (path) or a name in the workspace's environments/ folder; "
        "default and built-in: lab-default.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit a JSON document on stdout."),
) -> None:
    """Validate an environment: structure, duplicates and cross-references (exit 1 if invalid)."""
    ws = (ctx.obj or {}).get("workspace")
    run_service(
        lambda: service.check(environment, ws), as_json=as_json, text=_text, error_text=_error
    )
