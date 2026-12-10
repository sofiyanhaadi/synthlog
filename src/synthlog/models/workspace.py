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
    last_run: str | None = Field(None, description="Folder name of the newest run.")
    last_run_at: str | None = Field(None, description="Time of the newest run (ISO 8601).")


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


class WorkspaceCopyResult(WorkspaceInitResult):
    """`workspace init --from`: what was copied and what was left out."""

    source: str
    copied: list[str]
    skipped: list[str] = Field(
        default_factory=list, description="Source entries that are not part of a copy."
    )


class ShowDevice(BaseModel):
    id: str
    profile_family: str | None = None
    source_ip: str | None = None


class ShowHost(BaseModel):
    name: str
    ip: str | None = None
    role: str | None = None
    agents: list[str] = Field(default_factory=list)


class ShowEnvironment(BaseModel):
    file: str
    id: str | None = None
    devices: list[ShowDevice] = Field(default_factory=list)
    hosts: list[ShowHost] = Field(default_factory=list)
    error: str | None = Field(None, description="Why the file could not be read.")


class ShowStream(BaseModel):
    file: str
    id: str | None = None
    description: str = ""
    profiles: list[str] = Field(default_factory=list, description="Profile ids of the sources.")
    error: str | None = None


class ShowScenario(BaseModel):
    file: str
    id: str | None = None
    environment: str | None = None
    error: str | None = None


class ShowOverride(BaseModel):
    id: str
    file: str
    revision: int | None = None
    status: str | None = None
    shadows_library: bool = Field(description="A library profile has the same id.")


class ShowProfileChange(BaseModel):
    """A profile the newest run that used it recorded, which is not the same file today."""

    id: str
    state: str = Field(description="`changed` or `missing`.")
    run_id: str
    old_revision: int | None = None
    new_revision: int | None = None
    old_source: str | None = None
    new_source: str | None = None


class ShowRun(BaseModel):
    run_id: str
    kind: str = Field(description="`fire`, `replay` or `run` (a scenario).")
    subject: str | None = Field(None, description="Stream, profile, sample or scenario id.")
    time: str | None = None
    sink: str | None = None
    lines: int | None = None
    status: str = Field(description="completed, interrupted, failed or incomplete.")
    errors: list[str] = Field(default_factory=list)


class WorkspaceShow(BaseModel):
    name: str
    path: str
    description: str
    environments: list[ShowEnvironment]
    streams: list[ShowStream]
    scenarios: list[ShowScenario]
    defaults: WorkspaceDefaults
    targets: dict[str, str] = Field(description="As written; credentials in a URL are hidden.")
    overrides: list[ShowOverride]
    profile_errors: list[str] = Field(
        default_factory=list, description="Override files that are not valid profiles."
    )
    profiles_used: int = Field(description="Profiles recorded in the runs of this workspace.")
    profile_changes: list[ShowProfileChange] = Field(
        description="Changed or missing since their newest run; unchanged ones are left out."
    )
    runs: list[ShowRun]
    runs_total: int
