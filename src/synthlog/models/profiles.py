"""Result models of the profile services."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from synthlog.models.validation import SampleUse, ValidateResult


class ProfileSummary(BaseModel):
    id: str
    family: str
    vendor: str
    product: str
    log_type: str
    version_ref: str | None
    status: str
    revision: int
    approval: str | None = None  # approved only: intact, modified (edited since), unhashed
    source: str  # library or workspace
    path: str
    sha256: str
    representations: list[str]
    event_types: list[str]


class InvalidProfile(BaseModel):
    path: str
    id: str | None
    message: str
    field: str | None


class ProfileList(BaseModel):
    library: str
    workspace: str | None  # name of the workspace whose overrides are included
    profiles: list[ProfileSummary]
    invalid: list[InvalidProfile]


class ProfileDetail(BaseModel):
    summary: ProfileSummary
    profile: dict[str, Any]


class ScaffoldResult(BaseModel):
    id: str
    path: str
    scope: str  # library (_drafts) or workspace (override)
    samples: list[SampleUse]
    fields: int
    envelope: str
    single_line_fields: list[str]  # keys seen in only one selected line
    distinct_fields: list[str]  # keys whose values were all different: need a real source
    warnings: list[str]


class ApprovePreview(BaseModel):
    summary: ProfileSummary
    check: ValidateResult  # the shape check run just now


class ApproveResult(BaseModel):
    id: str
    revision: int
    reviewer: str
    date: str
    old_path: str
    new_path: str
