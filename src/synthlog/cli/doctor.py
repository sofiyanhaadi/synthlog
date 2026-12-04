"""`synthlog doctor`."""

from __future__ import annotations

import typer

from synthlog.cli.output import render_error_text, run_service
from synthlog.errors import SynthlogError
from synthlog.models.doctor import DoctorResult
from synthlog.services import doctor as service


def _lines(data: dict) -> list[str]:
    lines = [f"{'ok' if c['ok'] else 'FAIL'}: {c['name']}: {c['detail']}" for c in data["checks"]]
    lines += [f"warning: {w}" for w in data.get("warnings", [])]
    return lines


def _text(result: DoctorResult) -> str:
    return "\n".join(_lines(result.model_dump()))


def _error(exc: SynthlogError) -> str:
    if exc.data is None:
        return render_error_text(exc)
    return "\n".join(_lines(exc.data))


def doctor(
    wazuh: str | None = typer.Option(
        None, "--wazuh", help="Wazuh API URL, e.g. https://manager:55000 (credentials: env vars)."
    ),
    ca_cert: str | None = typer.Option(
        None, "--ca-cert", help="CA certificate file to trust for the Wazuh API."
    ),
    insecure: bool = typer.Option(
        False, "--insecure", help="Do not verify the Wazuh API certificate (lab only)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit a JSON document on stdout."),
) -> None:
    """Check the environment: Wazuh API connection, login and /logtest."""
    run_service(
        lambda: service.doctor(wazuh, ca_cert=ca_cert, insecure=insecure),
        as_json=as_json,
        text=_text,
        error_text=_error,
    )
