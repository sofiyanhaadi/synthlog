"""Environment file, minimal reader: only the devices and their `source_ip` (SPEC 4.4.1).

The full environment model (segments, users, hosts, interfaces) arrives with `env check`;
until then every other key is ignored, so a complete environment file loads fine.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def parse_ip(value: Any) -> str:
    """A normalized IPv4 or IPv6 address text; ValueError when it is not an IP address."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise ValueError(f"'{value}' is not an IP address") from None


class EnvDevice(BaseModel):
    """A device of the environment. `name` is accepted as another spelling of `id`."""

    model_config = ConfigDict(extra="ignore")

    id: str = Field(description="Device id, e.g. fgt-dc-01.")
    hostname: str | None = Field(None, description="Hostname the device logs under.")
    source_ip: str | None = Field(
        None, description="Address the device sends from; needed by `--identity bind`."
    )

    @model_validator(mode="before")
    @classmethod
    def _name(cls, data: Any) -> Any:
        if isinstance(data, dict) and "id" not in data and "name" in data:
            return {**data, "id": data["name"]}
        return data

    @field_validator("source_ip", mode="before")
    @classmethod
    def _ip(cls, value: Any) -> Any:
        return None if value is None else parse_ip(value)


class EnvironmentFile(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    devices: list[EnvDevice] = Field(default_factory=list)

    def source_ips(self) -> dict[str, str]:
        """Lower-cased device id and hostname to `source_ip`, for the devices that have one."""
        found: dict[str, str] = {}
        for device in self.devices:
            if device.source_ip is None:
                continue
            found[device.id.lower()] = device.source_ip
            if device.hostname:
                found[device.hostname.lower()] = device.source_ip
        return found
