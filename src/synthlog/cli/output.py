"""Rendering of result models and error handling for CLI commands."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import Any, Protocol, TypeVar

import typer

from synthlog.errors import SynthlogError
from synthlog.models.common import ErrorEnvelope, ErrorInfo, SuccessEnvelope
from synthlog.models.workspace import WorkspaceRef
from synthlog.services import context
from synthlog.services import workspace as workspace_service


class _Model(Protocol):
    """Structural type for Pydantic result models (keeps pydantic out of cli/)."""

    def model_dump(self, **kwargs: Any) -> dict[str, Any]: ...


T = TypeVar("T", bound=_Model)


def use_utf8_streams() -> None:
    """Write stdout and stderr as UTF-8, whatever the console or pipe encoding.

    On Windows a redirected stdout defaults to the ANSI code page (cp1252), so a JSON
    document with a character such as "\u00ae" would not be valid UTF-8 for the reader.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None and (stream.encoding or "").lower().replace("-", "") != "utf8":
            reconfigure(encoding="utf-8")


def render_text(result: _Model) -> str:
    """Render a result model as simple `key: value` lines."""
    return "\n".join(f"{key}: {value}" for key, value in result.model_dump().items())


def render_success_json(
    result: _Model, home: str | None = None, workspace: WorkspaceRef | None = None
) -> str:
    return SuccessEnvelope(
        data=result.model_dump(mode="json"), home=home, workspace=workspace
    ).model_dump_json()


def render_error_json(
    exc: SynthlogError, home: str | None = None, workspace: WorkspaceRef | None = None
) -> str:
    info = ErrorInfo(
        code=exc.exit_code, type=type(exc).__name__, message=exc.message, path=exc.path
    )
    envelope = ErrorEnvelope(error=info, home=home, workspace=workspace).model_dump(mode="json")
    if exc.data is not None:  # partial result (e.g. a fetch that failed on some files)
        envelope["data"] = exc.data
    return json.dumps(envelope)


def render_error_text(exc: SynthlogError) -> str:
    suffix = f" (at {exc.path})" if exc.path else ""
    return f"error: {exc.message}{suffix}"


def render_issues_text(exc: SynthlogError) -> str:
    """One `error:` line per issue in the error data (several problems), else the plain error."""
    issues = (exc.data or {}).get("issues") or []
    if len(issues) < 2:
        return render_error_text(exc)
    return "\n".join(
        f"error: {i['message']}" + (f" (at {i['path']})" if i["path"] else "") for i in issues
    )


def run_service(
    call: Callable[[], T],
    *,
    as_json: bool,
    scoped: bool = False,
    workspace: str | None = None,
    text: Callable[[T], str] | None = None,
    to_stderr: bool = False,
    error_text: Callable[[SynthlogError], str] | None = None,
) -> T:
    """Run a service call, print its result, and exit with the error's code on failure.

    With `scoped=True` the active workspace is resolved first (`workspace` is the explicit
    --workspace value) and reported in the envelope; library-level commands leave it null.
    `text` renders the result for humans when plain `key: value` lines would be unreadable.
    `to_stderr` sends the summary and errors to stderr, for commands whose stdout is data.
    `error_text` renders an error for humans when the plain `error: ...` line is not enough.
    Unexpected exceptions are not caught and propagate.
    """
    home = context.home_path()
    ref: WorkspaceRef | None = None
    try:
        if scoped:
            ref = workspace_service.current(workspace)
        result = call()
    except SynthlogError as exc:
        if as_json:
            typer.echo(render_error_json(exc, home, ref), err=to_stderr)
        else:
            typer.echo((error_text or render_error_text)(exc), err=True)
        raise typer.Exit(exc.exit_code) from exc
    if as_json:
        typer.echo(render_success_json(result, home, ref), err=to_stderr)
    else:
        body = text(result) if text else render_text(result)
        if ref is not None:
            body = f"workspace: {ref.name} ({ref.path})" + "\n" + body
        typer.echo(body, err=to_stderr)
    return result


def run_schema(call: Callable[[], dict[str, Any]]) -> None:
    """Print a JSON Schema document (always JSON); errors go to stderr as text."""
    try:
        schema = call()
    except SynthlogError as exc:
        typer.echo(render_error_text(exc), err=True)
        raise typer.Exit(exc.exit_code) from exc
    typer.echo(json.dumps(schema, indent=2))
