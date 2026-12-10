"""Observation routing (SPEC 4.4.3): which devices and host agents record an activity.

- A network device records `net.*` when the source and destination segments are different and
  both connected to its interfaces. Every such device records it, in environment order, unless
  the activity forces a `path`.
- `net.exploit` is recorded only by devices with an `ips` or `threat` feature.
- With `outcome: blocked`, the first inline device that can act on the activity blocks it;
  devices before it see the traffic pass, devices after it see nothing.
- A host agent records `auth.*`, `account.*` and `host.*` on the host it is installed on.

The profile's `observes` entries map each recording to an event type; their `when` conditions
are checked against `device_inline`, `outcome` (as that device saw it) and the activity's own
scalar attributes.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from typing import Any

from synthlog.models.environment import EnvDevice, EnvironmentFile, Host
from synthlog.profiles.schema import Observe, Profile, ValueSpec
from synthlog.scenario.activity import (
    Endpoint,
    HostActivity,
    HostNetwork,
    NetConnection,
    NetExploit,
    NetworkActivity,
)

AnyActivity = NetworkActivity | HostActivity

# Host agent name (environment `hosts[].agents`) -> profiles it produces.
AGENT_PROFILES: dict[str, tuple[str, ...]] = {
    "windows_security": ("microsoft.windows.security",),
    "sysmon": ("microsoft.windows.sysmon",),
}
# Device features that make a device inspect exploit traffic.
EXPLOIT_FEATURES = frozenset({"ips", "threat"})
# Outcome a device sees when the traffic passes it on the way to a blocker further on.
_PASSED = {"net.connection": "allowed", "net.exploit": "detected"}


class RouteError(ValueError):
    """The activity refers to something the environment does not have."""

    def __init__(self, message: str, path: str | None = None) -> None:
        super().__init__(message)
        self.path = path


@dataclass(frozen=True)
class Observation:
    """One log line to render: this profile's event type, on this device or host agent."""

    profile_id: str
    event_type: str
    outcome: str | None
    set: dict[str, ValueSpec] = field(default_factory=dict)
    device: str | None = None
    host: str | None = None
    agent: str | None = None
    inline: bool = False

    @property
    def observer(self) -> str:
        return self.device or f"{self.host}/{self.agent}"


@dataclass
class RouteResult:
    observations: list[Observation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    blocked_by: str | None = None
    # Detection alerts (`detect`), filled by scenario.detect; one per activity, not per count.
    alerts: list[Observation] = field(default_factory=list)


def profile_family(profile_id: str) -> str:
    """`fortinet.fortigate.utm_ips` -> `fortinet.fortigate`."""
    return profile_id.rsplit(".", 1)[0]


class Router:
    def __init__(self, env: EnvironmentFile, profiles: Iterable[Profile]) -> None:
        self.env = env
        self._segments: list[tuple[str, IPv4Network, bool]] = [
            (s.name, ip_network(s.cidr), s.external)
            for s in env.segments  # type: ignore[misc]
        ]
        self._hosts: dict[str, Host] = {h.name.lower(): h for h in env.hosts}
        self._devices: dict[str, EnvDevice] = {d.id: d for d in env.devices}
        self._profiles: dict[str, Profile] = {}
        self._by_family: dict[str, list[Profile]] = {}
        for profile in profiles:
            self._profiles[profile.id] = profile
            self._by_family.setdefault(profile_family(profile.id), []).append(profile)

    # -- lookups -------------------------------------------------------------------------

    def host(self, name: str, path: str) -> Host:
        host = self._hosts.get(name.lower())
        if host is None:
            raise RouteError(f"unknown host '{name}'", path)
        return host

    def _segment_of_ip(self, ip: IPv4Address) -> str | None:
        for name, net, _external in self._segments:
            if ip in net:
                return name
        externals = [name for name, _net, external in self._segments if external]
        return externals[0] if externals else None

    def segment(self, endpoint: Endpoint, path: str) -> str | None:
        """The segment an endpoint sits in; addresses outside every segment are external."""
        if endpoint.host is not None:
            host = self.host(endpoint.host, f"{path}.host")
            if host.segment:
                return host.segment
            return self._segment_of_ip(ip_address(host.ip))  # type: ignore[arg-type]
        assert endpoint.ip is not None
        return self._segment_of_ip(endpoint.ip)

    # -- routing -------------------------------------------------------------------------

    def route(self, activity: AnyActivity, path: str = "activity") -> RouteResult:
        if isinstance(activity, NetConnection | NetExploit):
            result = self._route_network(activity, path)
        else:
            result = self._route_host(activity, path)
        if not result.observations:
            result.warnings.append(
                f"{path}: {activity.type} is not recorded by any device or agent"
            )
        return result

    def _network_path(self, activity: NetConnection | NetExploit, path: str) -> list[EnvDevice]:
        if activity.path is not None:
            devices = []
            for i, device_id in enumerate(activity.path):
                device = self._devices.get(device_id)
                if device is None:
                    raise RouteError(f"unknown device '{device_id}'", f"{path}.path.{i}")
                devices.append(device)
            return devices
        src = self.segment(activity.src, f"{path}.src")
        dst = self.segment(activity.dst, f"{path}.dst")
        if src is None or dst is None or src == dst:
            return []
        return [
            d for d in self.env.devices if {src, dst} <= {i.segment for i in d.interfaces.values()}
        ]

    def _inspects(self, device: EnvDevice, activity: NetConnection | NetExploit) -> bool:
        if isinstance(activity, NetExploit):
            return bool(EXPLOIT_FEATURES & set(device.features))
        return True

    def _route_network(self, activity: NetConnection | NetExploit, path: str) -> RouteResult:
        result = RouteResult()
        devices = self._network_path(activity, path)
        blocker = None
        if activity.outcome == "blocked":
            blocker = next((d for d in devices if d.inline and self._inspects(d, activity)), None)
            if blocker is None and devices:
                result.warnings.append(
                    f"{path}: outcome is blocked but no inline device on the path can block "
                    f"{activity.type}; it is logged as passing"
                )
        result.blocked_by = blocker.id if blocker else None
        for device in devices:
            if not self._inspects(device, activity):
                continue
            if device is blocker:
                seen = "blocked"
            elif activity.outcome == "blocked":  # passed here, blocked further on (or nowhere)
                seen = _PASSED[activity.type]
            else:
                seen = activity.outcome
            ctx = {**_scalars(activity), "device_inline": device.inline, "outcome": seen}
            for profile in self._by_family.get(device.profile_family or "", []):
                for obs in _matching(profile.observes, activity.type, ctx):
                    result.observations.append(
                        Observation(
                            profile_id=profile.id,
                            event_type=obs.event_type,
                            outcome=seen,
                            set=dict(obs.set),
                            device=device.id,
                            inline=device.inline,
                        )
                    )
            if device is blocker:
                break
        return result

    def _route_host(self, activity: HostActivity, path: str) -> RouteResult:
        result = RouteResult()
        host = self.host(activity.host, f"{path}.host")
        if isinstance(activity, HostNetwork):
            self.segment(activity.dst, f"{path}.dst")  # an unknown host name is an error
        outcome = getattr(activity, "outcome", None)
        ctx = {**_scalars(activity), "outcome": outcome}
        for agent in host.agents:
            for profile_id in AGENT_PROFILES.get(agent, ()):
                profile = self._profiles.get(profile_id)
                if profile is None:
                    continue
                for obs in _matching(profile.observes, activity.type, ctx):
                    result.observations.append(
                        Observation(
                            profile_id=profile.id,
                            event_type=obs.event_type,
                            outcome=outcome,
                            set=dict(obs.set),
                            host=host.name,
                            agent=agent,
                        )
                    )
        return result


def _scalars(activity: Any) -> dict[str, Any]:
    return {
        k: v
        for k, v in activity.model_dump(exclude={"type"}).items()
        if isinstance(v, str | int | float | bool)
    }


def _matching(observes: list[Observe], activity_type: str, ctx: dict[str, Any]) -> list[Observe]:
    return [
        obs
        for obs in observes
        if obs.activity == activity_type
        and all(k in ctx and ctx[k] == v for k, v in obs.when.items())
    ]
