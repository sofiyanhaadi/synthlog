"""Sender identity (`--identity default|bind`): which address each device sends from."""

from __future__ import annotations

from pydantic import BaseModel, Field


class IdentityDevice(BaseModel):
    id: str
    hostname: str
    source_ip: str
    local: bool | None = Field(
        None, description="Whether source_ip is an address of this machine (bind only)."
    )


class IdentityPlan(BaseModel):
    mode: str  # "default" or "bind"
    devices: list[IdentityDevice] = Field(default_factory=list)  # bind only
    applied: bool = True  # False: bind has no effect on this sink (file, stdout)
