"""Result model of `synthlog wazuh-agent enroll`."""

from __future__ import annotations

from pydantic import BaseModel, Field


class AgentEnrolled(BaseModel):
    """A registered agent. The key itself is only in the key file."""

    id: str = Field(description="Agent id the manager gave.")
    name: str
    manager: str = Field(description="host:port of the enrollment service.")
    key_file: str = Field(description="File that now holds the agent's key.")
    out: str = Field(description="The --out value that sends as this agent.")
    warnings: list[str] = Field(default_factory=list)
