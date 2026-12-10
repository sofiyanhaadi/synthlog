"""JSON Schema export by document kind."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from synthlog.errors import InputError
from synthlog.models.environment import EnvironmentFile
from synthlog.models.stream import Stream
from synthlog.models.workspace import WorkspaceConfig
from synthlog.profiles.schema import Profile
from synthlog.scenario.schema import Scenario

_KINDS: dict[str, type[BaseModel]] = {
    "environment": EnvironmentFile,
    "profile": Profile,
    "scenario": Scenario,
    "stream": Stream,
    "workspace": WorkspaceConfig,
}


def get_schema(kind: str) -> dict[str, Any]:
    model = _KINDS.get(kind)
    if model is None:
        raise InputError(f"unknown schema kind '{kind}'; available: {', '.join(sorted(_KINDS))}")
    return model.model_json_schema()
