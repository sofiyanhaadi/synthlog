"""`synthlog doctor`."""

from __future__ import annotations

import typer

from synthlog.cli.output import render_error_text, run_service
from synthlog.errors import SynthlogError
from synthlog.models.doctor import DoctorResult
from synthlog.services import doctor as service


def _lines(data: dict) -> list[str]:
    lines = [f"{'ok' if c['ok'] else 'FAIL'}: {c['name']}: {c['detail']}" for c in data["checks"]]
    for row in data.get("identity") or []:
        state = "present" if row["local"] else "MISSING"
        lines.append(f"  {row['id']} ({row['hostname']}): {row['source_ip']} {state}")
    if data.get("hints"):
        lines.append("add the missing addresses as aliases (needs administrator rights; not run):")
        lines += [f"  {hint}" for hint in data["hints"]]
    lines += [f"warning: {w}" for w in data.get("warnings", [])]
    return lines


def _text(result: DoctorResult) -> str:
    return "\n".join(_lines(result.model_dump()))


def _error(exc: SynthlogError) -> str:
    if exc.data is None:
        return render_error_text(exc)
    return "\n".join(_lines(exc.data))


def doctor(
    ctx: typer.Context,
    identity: bool = typer.Option(
        False,
        "--identity",
        help="Check that the source IP of every device is an address of this machine "
        "(needed by --identity bind). Needs --env and/or --stream. Exit 1 if any is missing.",
    ),
    env: str | None = typer.Option(
        None, "--env", help="Environment file: devices with a source_ip (path; see --identity)."
    ),
    stream: str | None = typer.Option(
        None, "--stream", help="A stream file (path) or name; with --identity."
    ),
    seed: int | None = typer.Option(
        None, "--seed", help="Seed of the stream's lab devices (default: the stream's, or 1)."
    ),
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
    """Check the environment: sender source IPs (--identity), Wazuh API login and /logtest."""
    ws = (ctx.obj or {}).get("workspace")
    run_service(
        lambda: service.doctor(
            wazuh,
            ca_cert=ca_cert,
            insecure=insecure,
            identity=identity,
            env=env,
            stream=stream,
            seed=seed,
            workspace=ws,
        ),
        as_json=as_json,
        text=_text,
        error_text=_error,
    )
