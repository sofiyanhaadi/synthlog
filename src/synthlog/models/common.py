"""Common result models: output envelope, errors and version info."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from synthlog.models.workspace import WorkspaceRef


class VersionInfo(BaseModel):
    version: str
    python: str


class ErrorInfo(BaseModel):
    code: int
    type: str
    message: str
    path: str | None = None


class SuccessEnvelope(BaseModel):
    ok: bool = True
    data: Any
    home: str | None = None
    workspace: WorkspaceRef | None = None


class ErrorEnvelope(BaseModel):
    ok: bool = False
    error: ErrorInfo
    home: str | None = None
    workspace: WorkspaceRef | None = None
