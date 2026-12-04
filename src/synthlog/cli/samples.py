"""`synthlog samples` commands."""

from __future__ import annotations

import typer

from synthlog.cli.output import run_service
from synthlog.services import samples as service

samples_app = typer.Typer(help="Fetch and locate sample logs.", no_args_is_help=True)

_ONLY = typer.Option(None, "--only", help="Fetch only this package (repeatable).")
_JSON = typer.Option(False, "--json", help="Emit a JSON document on stdout.")


@samples_app.command("fetch")
def fetch(
    only: list[str] | None = _ONLY,
    all_: bool = typer.Option(False, "--all", help="Fetch every package in the manifest."),
    force: bool = typer.Option(False, "--force", help="Download again even if cached."),
    as_json: bool = _JSON,
) -> None:
    """Download Elastic integration pipeline samples (pilot packages by default)."""
    run_service(lambda: service.fetch(only, all_, force), as_json=as_json)


@samples_app.command("resolve")
def resolve(
    ref: str = typer.Argument(
        ..., help="'elastic-integrations@<commit>:<path>' or 'synthlog:samples/<path>'."
    ),
    as_json: bool = _JSON,
) -> None:
    """Print the local path of a sample reference."""
    run_service(lambda: service.resolve(ref), as_json=as_json)
