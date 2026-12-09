"""Exception hierarchy shared by all layers. Each error maps to a CLI exit code."""

from __future__ import annotations

from typing import Any


class SynthlogError(Exception):
    """Base class for expected, user-facing errors."""

    exit_code: int = 1

    def __init__(
        self, message: str, path: str | None = None, data: dict[str, Any] | None = None
    ) -> None:
        super().__init__(message)
        self.message = message
        self.path = path
        self.data = data  # optional partial result, reported in the JSON error envelope


class ValidationFailed(SynthlogError):
    """A profile, scenario or other document failed validation."""

    exit_code = 1


class InputError(SynthlogError):
    """Bad arguments, missing files or otherwise unusable input."""

    exit_code = 2


class SendError(SynthlogError):
    """Delivering events to a sink failed."""

    exit_code = 3


class RunInterrupted(SynthlogError):
    """The user stopped a run with Ctrl+C. The sink was flushed and `run.json` written."""

    exit_code = 130
