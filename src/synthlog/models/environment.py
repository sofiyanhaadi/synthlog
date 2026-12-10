"""Environment file (SPEC 4.4.1): segments, users, hosts with agents, and devices.

Every top-level key is optional, so a file that only lists devices (all that `--env` needs for
`source_ip`) is still a valid environment. Cross-references (an interface naming a segment, a
host naming its owner) are checked by `services.environment.check_references`, which reports
the field path of each problem.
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


def parse_cidr(value: Any) -> str:
    """A normalized network (`10.20.0.0/16`); ValueError unless valid and without host bits."""
    try:
        return str(ipaddress.ip_network(str(value).strip(), strict=True))
    except ValueError:
        raise ValueError(f"'{value}' is not a network in CIDR notation") from None


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Org(_Strict):
    name: str | None = Field(None, description="Organization name.")
    dns_domain: str | None = Field(None, description="DNS domain, e.g. corp.example.com.")
    ad_domain: str | None = Field(None, description="Active Directory (NetBIOS) domain.")
    timezone: str | None = Field(None, description="IANA time zone name, e.g. Asia/Jakarta.")


class Segment(_Strict):
    name: str = Field(description="Segment name, unique in the environment.")
    cidr: str = Field(description="Address range in CIDR notation; segments must not overlap.")
    external: bool = Field(False, description="True for networks outside the organization.")

    @field_validator("cidr", mode="before")
    @classmethod
    def _cidr(cls, value: Any) -> str:
        return parse_cidr(value)


class User(_Strict):
    name: str = Field(description="Account name, unique in the environment.")
    dept: str | None = Field(None, description="Department.")
    sid: str | None = Field(None, description="Windows security identifier.")
    privileged: bool = Field(False, description="Administrative account.")


class Host(_Strict):
    name: str = Field(description="Host name, unique in the environment.")
    fqdn: str | None = Field(None, description="Fully qualified domain name.")
    ip: str = Field(description="Address; must fall inside one of the segments.")
    os: str | None = Field(None, description="Operating system, e.g. windows11, ubuntu22.")
    owner: str | None = Field(None, description="Name of a user in `users`.")
    role: str | None = Field(None, description="Role, e.g. workstation, web, dc.")
    segment: str | None = Field(None, description="Segment name; derived from `ip` when left out.")
    agents: list[str] = Field(
        default_factory=list,
        description="Agents installed on the host (windows_security, sysmon, vision_one, ...).",
    )

    @field_validator("ip", mode="before")
    @classmethod
    def _ip(cls, value: Any) -> str:
        return parse_ip(value)


class Interface(_Strict):
    segment: str = Field(description="Name of the segment this interface is connected to.")
    role: str | None = Field(None, description="Interface role, e.g. wan, lan, dmz.")
    zone: str | None = Field(
        None,
        description="Firewall zone, e.g. untrust (PAN-OS); the segment name when left out.",
    )


class EnvDevice(BaseModel):
    """A device of the environment. `name` is accepted as another spelling of `id`."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="Device id, unique in the environment, e.g. fgt-dc-01.")
    profile_family: str | None = Field(
        None, description="Profile family the device logs as, e.g. fortinet.fortigate."
    )
    hostname: str | None = Field(None, description="Hostname the device logs under.")
    serial: str | None = Field(None, description="Serial number.")
    tenant: str | None = Field(None, description="Tenant name, for cloud products.")
    source_ip: str | None = Field(
        None, description="Address the device sends from; needed by `--identity bind`."
    )
    inline: bool = Field(False, description="Can block traffic, not only watch it.")
    interfaces: dict[str, Interface] = Field(
        default_factory=dict, description="Interface name to the segment it connects."
    )
    features: list[str] = Field(
        default_factory=list, description="Enabled features, e.g. ips, app_control, threat."
    )

    @model_validator(mode="before")
    @classmethod
    def _name(cls, data: Any) -> Any:
        if isinstance(data, dict) and "id" not in data and "name" in data:
            data = {k: v for k, v in data.items() if k != "name"} | {"id": data["name"]}
        return data

    @field_validator("source_ip", mode="before")
    @classmethod
    def _ip(cls, value: Any) -> Any:
        return None if value is None else parse_ip(value)


class EnvironmentFile(_Strict):
    id: str | None = Field(None, description="Environment id.")
    org: Org = Field(default_factory=Org)
    segments: list[Segment] = Field(default_factory=list)
    users: list[User] = Field(default_factory=list)
    hosts: list[Host] = Field(default_factory=list)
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


class EnvIssue(BaseModel):
    path: str | None = Field(None, description="Dotted field path, e.g. devices.0.interfaces.p1.")
    message: str


class EnvCounts(BaseModel):
    segments: int = 0
    hosts: int = 0
    users: int = 0
    devices: int = 0


class EnvCheckResult(BaseModel):
    """Result of `env check`."""

    ok: bool = True
    id: str | None = None
    source: str = Field(description="File path, or `lab-default` for the built-in environment.")
    counts: EnvCounts
    warnings: list[str] = Field(default_factory=list)
    issues: list[EnvIssue] = Field(default_factory=list)
