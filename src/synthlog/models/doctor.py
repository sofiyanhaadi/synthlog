"""Result model of `synthlog doctor`."""

from __future__ import annotations

from pydantic import BaseModel, Field

from synthlog.models.identity import IdentityDevice


class DoctorCheck(BaseModel):
    name: str
    ok: bool
    detail: str


class DoctorResult(BaseModel):
    passed: bool
    checks: list[DoctorCheck] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    identity: list[IdentityDevice] | None = Field(
        None, description="`--identity`: the source address of each device and whether it is local."
    )
    hints: list[str] = Field(
        default_factory=list, description="Commands that would add the missing addresses (text)."
    )
