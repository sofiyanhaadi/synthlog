"""synthlog command-line entry point."""

from __future__ import annotations

import typer

from synthlog.cli.catalog import catalog_app
from synthlog.cli.doctor import doctor
from synthlog.cli.env import env_app
from synthlog.cli.fire import fire
from synthlog.cli.output import run_schema, run_service, use_utf8_streams
from synthlog.cli.profile import profile_app
from synthlog.cli.replay import replay
from synthlog.cli.run import run
from synthlog.cli.samples import samples_app
from synthlog.cli.scenario import scenario_app
from synthlog.cli.skill import skill_app
from synthlog.cli.wazuh_agent import wazuh_agent_app
from synthlog.cli.workspace import workspace_app
from synthlog.services import schema as schema_service
from synthlog.services import system

app = typer.Typer(help="synthlog: synthetic security log generator.", no_args_is_help=True)
app.add_typer(workspace_app, name="workspace")
app.add_typer(samples_app, name="samples")
app.add_typer(profile_app, name="profile")
app.add_typer(env_app, name="env")
app.add_typer(scenario_app, name="scenario")
app.add_typer(catalog_app, name="catalog")
app.add_typer(skill_app, name="skill")
app.add_typer(wazuh_agent_app, name="wazuh-agent")
app.command("fire")(fire)
app.command("replay")(replay)
app.command("run")(run)
app.command("doctor")(doctor)


@app.callback()
def _root(
    ctx: typer.Context,
    workspace: str | None = typer.Option(
        None, "--workspace", "-w", help="Workspace name or folder (overrides SYNTHLOG_WORKSPACE)."
    ),
) -> None:
    """synthlog: synthetic security log generator."""
    use_utf8_streams()
    ctx.obj = {"workspace": workspace}


@app.command()
def version(
    as_json: bool = typer.Option(False, "--json", help="Emit a JSON document on stdout."),
) -> None:
    """Show the synthlog and Python versions."""
    run_service(system.get_version, as_json=as_json)


@app.command()
def schema(
    kind: str = typer.Argument(
        ..., help="Document kind: profile, stream, workspace, environment or scenario."
    ),
) -> None:
    """Print the JSON Schema of a document kind."""
    run_schema(lambda: schema_service.get_schema(kind))
