"""JSON Schema export by document kind."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from synthlog.errors import InputError
from synthlog.models.stream import Stream
from synthlog.models.workspace import WorkspaceConfig
from synthlog.profiles.schema import Profile

_KINDS: dict[str, type[BaseModel]] = {
    "profile": Profile,
    "stream": Stream,
    "workspace": WorkspaceConfig,
}


def get_schema(kind: str) -> dict[str, Any]:
    model = _KINDS.get(kind)
    if model is None:
        raise InputError(f"unknown schema kind '{kind}'; available: {', '.join(sorted(_KINDS))}")
    return model.model_json_schema()
