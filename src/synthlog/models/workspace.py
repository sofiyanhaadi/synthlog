"""Workspace models: `synthlog.yaml` schema and service results."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class WorkspaceDefaults(BaseModel):
    model_config = ConfigDict(extra="forbid")

    products: dict[str, str] = Field(
        default_factory=dict, description="Domain id to profile family."
    )


class WorkspaceConfig(BaseModel):
    """Content of a workspace's `synthlog.yaml`."""

    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    defaults: WorkspaceDefaults = Field(default_factory=WorkspaceDefaults)
    targets: dict[str, str] = Field(default_factory=dict, description="Target name to URI.")


class WorkspaceRef(BaseModel):
    """The active workspace and the rule that selected it."""

    name: str
    path: str
    source: str


class WorkspaceEntry(BaseModel):
    name: str
    description: str
    path: str
    exists: bool
    last_run: str | None


class WorkspaceList(BaseModel):
    home: str
    workspaces: list[WorkspaceEntry]


class WorkspaceInitResult(BaseModel):
    name: str
    path: str


class WorkspaceForgetResult(BaseModel):
    name: str
    path: str
    removed_files: bool = False
