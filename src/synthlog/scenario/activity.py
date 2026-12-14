"""Activities: vendor-neutral events.

An activity says what happened (a connection, an exploit attempt, a logon), not who logged it.
The router (`scenario.router`) decides which devices and host agents record it.
"""

from __future__ import annotations

from ipaddress import IPv4Address, ip_address
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Scalar = str | int | float | bool


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Endpoint(_Strict):
    """One end of a network activity: a host from the environment, or a bare address.

    Written as a mapping, or as a string shorthand: an address (`203.0.113.7`), a host name, or
    `host:NAME` as in the scenario examples.
    """

    host: str | None = Field(None, description="Name of a host in the environment.")
    ip: IPv4Address | None = Field(None, description="Address, for endpoints that are not hosts.")
    country: str | None = Field(
        None,
        description="Country in the vendor's spelling (FortiGate: 'Russian Federation'); "
        "profiles fall back to their own default (e.g. 'Reserved').",
    )

    @model_validator(mode="before")
    @classmethod
    def _shorthand(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        if value.startswith("host:"):
            return {"host": value[5:]}
        try:
            ip_address(value)
        except ValueError:
            return {"host": value}
        return {"ip": value}

    @model_validator(mode="after")
    def _one_of(self) -> Endpoint:
        if (self.host is None) == (self.ip is None):
            raise ValueError("an endpoint needs exactly one of 'host' or 'ip'")
        return self


class _Activity(_Strict):
    detect: dict[str, Scalar] | None = Field(
        None,
        description="Alert products (EDR/XDR) that raise an alert for this activity, e.g. "
        "{vision_one: 'Suspicious Encoded PowerShell Spawned by Office Application'}.",
    )
    count: int = Field(1, ge=1, le=10_000, description="Repeat the activity this many times.")


class _Network(_Activity):
    path: list[str] | None = Field(
        None, description="Force the network devices that see the traffic, in order (device ids)."
    )


class NetConnection(_Network):
    type: Literal["net.connection"]
    src: Endpoint
    dst: Endpoint
    port: int = Field(ge=0, le=65535)
    proto: Literal["tcp", "udp", "icmp"] = "tcp"
    app: str | None = None
    bytes: int | None = Field(
        None,
        ge=0,
        description="Bytes of the session in both directions, for a download: a tenth of them "
        "counts as sent by the source. For an upload use `bytes_sent`.",
    )
    bytes_sent: int | None = Field(
        None, ge=0, description="Bytes the source sent, e.g. the size of an exfiltration."
    )
    bytes_received: int | None = Field(None, ge=0, description="Bytes the source received.")
    outcome: Literal["allowed", "blocked"] = "allowed"

    @model_validator(mode="after")
    def _one_size(self) -> NetConnection:
        if self.bytes is not None and (self.bytes_sent, self.bytes_received) != (None, None):
            raise ValueError("use either 'bytes' or 'bytes_sent' and 'bytes_received'")
        return self


class NetExploit(_Network):
    type: Literal["net.exploit"]
    src: Endpoint
    dst: Endpoint
    port: int = Field(ge=0, le=65535)
    cve: str | None = None
    url: str | None = None
    user_agent: str | None = None
    outcome: Literal["detected", "blocked"] = "detected"


class AuthLogon(_Activity):
    type: Literal["auth.logon"]
    host: str
    user: str
    logon_type: int = 3
    source_ip: IPv4Address | None = None
    outcome: Literal["success", "failure"] = "success"
    reason: Literal["bad_password", "unknown_user"] | None = Field(
        None,
        description="Why a failed logon failed; left out, a failure is a wrong password "
        "(the account exists). Ignored for a successful logon.",
    )
    privileged: bool = False

    @model_validator(mode="after")
    def _failure_reason(self) -> AuthLogon:
        if self.outcome == "failure" and self.reason is None:
            self.reason = "bad_password"
        elif self.outcome == "success":
            self.reason = None
        return self


class AccountChange(_Activity):
    type: Literal["account.change"]
    host: str
    actor: str
    target: str
    action: Literal["created", "deleted", "enabled", "disabled", "password_reset"] = "created"


class FileInfo(_Strict):
    """Version information of a program, where a scenario needs to state it."""

    original_file_name: str | None = Field(
        None, description="e.g. `rclone.exe`, also when the program was renamed."
    )
    description: str | None = None
    product: str | None = None
    company: str | None = None
    file_version: str | None = None


class HostProcess(_Activity):
    type: Literal["host.process"]
    host: str
    user: str | None = None
    image: str
    command_line: str | None = None
    parent: str | None = None
    parent_command_line: str | None = Field(
        None,
        description="Command line of the parent process; left out, it is the parent path "
        "(in double quotes when the path has a space, as Windows writes it).",
    )
    file_info: FileInfo | None = Field(
        None,
        description="Version information of `image` (Sysmon OriginalFileName, Description, "
        "Product, Company, FileVersion). Known for Windows programs in their own folder; any "
        "other program has none unless it is given here.",
    )
    integrity: Literal["Low", "Medium", "High", "System"] | None = Field(
        None,
        description="Integrity level; left out, System for a service account, High for a "
        "privileged user of the environment, else Medium.",
    )


class HostNetwork(_Activity):
    type: Literal["host.network"]
    host: str
    user: str | None = Field(
        None, description="Account of the process; the host's owner if left out."
    )
    process: str
    dst: Endpoint
    port: int = Field(ge=0, le=65535)


class HostFile(_Activity):
    type: Literal["host.file"]
    host: str
    user: str | None = Field(
        None, description="Account of the process; the host's owner if left out."
    )
    process: str
    path: str = Field(description="File path.")
    action: Literal["create", "modify", "delete"] = "create"


Activity = Annotated[
    NetConnection | NetExploit | AuthLogon | AccountChange | HostProcess | HostNetwork | HostFile,
    Field(discriminator="type"),
]
NetworkActivity = NetConnection | NetExploit
HostActivity = AuthLogon | AccountChange | HostProcess | HostNetwork | HostFile
