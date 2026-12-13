"""`synthlog wazuh-agent` commands."""

from __future__ import annotations

import typer

from synthlog.cli.output import run_service
from synthlog.models.wazuh_agent import AgentEnrolled
from synthlog.services import wazuh_agent as service

wazuh_agent_app = typer.Typer(
    help="Register the Wazuh agent that a 'wazuh-agent://' target sends as.",
    no_args_is_help=True,
)


@wazuh_agent_app.callback()
def _group() -> None:
    """Register the Wazuh agent that a 'wazuh-agent://' target sends as."""


def _enroll_text(result: AgentEnrolled) -> str:
    return "\n".join(
        [
            f"registered: agent {result.id} ({result.name}) on {result.manager}",
            f"key file: {result.key_file} (keep it private)",
            f'send with: --out "{result.out}"',
            *[f"warning: {w}" for w in result.warnings],
        ]
    )


@wazuh_agent_app.command("enroll")
def enroll(
    manager: str = typer.Argument(..., help="Wazuh manager: host or host:port (default 1515)."),
    name: str = typer.Option(..., "--name", help="Name of the new agent, e.g. synthlog-lab."),
    key_file: str = typer.Option(
        ...,
        "--key-file",
        metavar="PATH",
        help="New file for the agent's key. Never overwritten, never inside a git repository.",
    ),
    password_env: str | None = typer.Option(
        None,
        "--password-env",
        metavar="NAME",
        help="Environment variable with the enrollment password, if the manager asks for one.",
    ),
    ca_cert: str | None = typer.Option(
        None,
        "--ca-cert",
        help="Certificate file to trust: the manager's own certificate or its CA. "
        "The host name is not compared.",
    ),
    insecure: bool = typer.Option(
        False, "--insecure", help="Do not verify the manager's certificate (lab only)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit a JSON document on stdout."),
) -> None:
    """Register a new agent on a Wazuh manager and save its key.

    This adds an agent record on the manager, and it stays there until someone removes it.
    """
    run_service(
        lambda: service.enroll(
            manager,
            name=name,
            key_file=key_file,
            password_env=password_env,
            ca_cert=ca_cert,
            insecure=insecure,
        ),
        as_json=as_json,
        text=_enroll_text,
    )
