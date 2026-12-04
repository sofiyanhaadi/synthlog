"""Result models for the `samples` commands."""

from __future__ import annotations

from pydantic import BaseModel


class SamplesFetchResult(BaseModel):
    source: str
    commit: str
    destination: str
    packages: list[str]
    downloaded: int
    skipped: int
    failed: int
    failed_paths: list[str]


class SampleRef(BaseModel):
    ref: str
    path: str
