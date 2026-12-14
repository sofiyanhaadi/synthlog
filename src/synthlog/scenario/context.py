"""Context adapter: turns scenario entities and activities into what the render engine reads.

The engine reads `device`, `host`, `user` and `activity` mappings (render/context.py). Mode 1
makes them up (`env/lab_default.py`); here they come from the environment:

- `device`: the environment device, in the shape of a lab `Device`. What the environment does
  not say (serial, source address, Check Point names) is drawn from a generator seeded by the
  run seed and the device id, so it is the same on every run. `tz_offset` is the organization's
  zone at the start of the scenario (UTC, with a warning, when the zone cannot be loaded).
- `host` and `user`: an environment host, and the user the activity is about (`user`, `actor`
  or the host's owner), with the AD domain of the organization.
- `activity`: every scalar attribute of the activity, `outcome` as the observing device saw it,
  and the endpoints of `net.*` and `host.network` as `src.ip`, `src.host`, `src.country`,
  `src.port`, `dst.ip`, `dst.host`, `dst.country` and `dst.port`. `src.name` and `dst.name` are
  the FQDN of an environment host, or the IP of any other address (the host part of a URL).
  The source port of a network activity is an ephemeral port drawn per occurrence, so every
  device records the same one.
- `activity.conn.*` for a network device: the same connection as a connection-tracking firewall
  names it (`pipeline.activity.connection`). Which side is the outer one follows from the
  segments and the roles of the device's interfaces.
"""

from __future__ import annotations

import hashlib
import random
import uuid
from datetime import datetime
from ipaddress import ip_address, ip_network
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from synthlog.env.lab_default import (
    ADMIN_ACCOUNT,
    DOMAIN,
    Device,
    lab_device,
)
from synthlog.models.environment import EnvDevice, EnvironmentFile, Host
from synthlog.pipeline.activity import connection, http_request
from synthlog.pipeline.process_info import process_info
from synthlog.profiles.schema import Profile
from synthlog.scenario.activity import Endpoint, HostNetwork, NetConnection, NetExploit

EPHEMERAL_PORTS = (32768, 60999)
_ADMIN_RID = 1121
_FIRST_RID = 1104
_BUILT_IN_RID = 500  # the built-in administrator account of a domain
_DC_ROLES = ("dc", "domain_controller")
# Service accounts, by upper-cased name: they are not accounts of the domain.
_SERVICE_SIDS = {"SYSTEM": "S-1-5-18", "LOCAL SERVICE": "S-1-5-19", "NETWORK SERVICE": "S-1-5-20"}


def _rng(*parts: object) -> random.Random:
    return random.Random("/".join(str(p) for p in parts))


def _offset_text(moment: datetime, zone: ZoneInfo) -> str:
    delta = moment.astimezone(zone).utcoffset()
    assert delta is not None
    minutes = int(delta.total_seconds() // 60)
    sign = "-" if minutes < 0 else "+"
    return f"{sign}{abs(minutes) // 60:02d}{abs(minutes) % 60:02d}"


def _tenant_number(tenant: str) -> str:
    """The five-digit tenant number of a named cloud tenant."""
    digest = hashlib.sha256(tenant.encode("utf-8")).digest()
    return str(10000 + int.from_bytes(digest[:4], "big") % 90000)


def _sid_base(rng: random.Random) -> str:
    return "S-1-5-21-" + "-".join(str(rng.randrange(10**9, 4 * 10**9)) for _ in range(3))


class ScenarioContext:
    """Builds the engine's context for the entities of one environment."""

    def __init__(self, env: EnvironmentFile, seed: int, start: datetime) -> None:
        self.env = env
        self.seed = seed
        self.warnings: list[str] = []
        self._hosts = {h.name.lower(): h for h in env.hosts}
        self._users = {u.name.lower(): (i, u) for i, u in enumerate(env.users)}
        self._devices: dict[tuple[str, str], Device] = {}
        self.tz_name, self.tz_offset = self._zone(start)
        sids = [u.sid for u in env.users if u.sid and u.sid.count("-") >= 7]
        self._domain_sid = (
            sids[0].rsplit("-", 1)[0] if sids else _sid_base(_rng(seed, "domain-sid"))
        )
        admin = next((u for u in env.users if u.privileged), None)
        self._admin_account = admin.name if admin else ADMIN_ACCOUNT
        self._admin_sid = admin.sid if admin and admin.sid else f"{self._domain_sid}-{_ADMIN_RID}"
        org = env.org
        self.engine_env: dict[str, Any] = {
            "org.name": org.name or "",
            "org.dns_domain": org.dns_domain or "",
            "org.ad_domain": org.ad_domain or "",
            "org.timezone": org.timezone or "UTC",
        }

    # -- entities ------------------------------------------------------------------------

    def _zone(self, start: datetime) -> tuple[str, str]:
        name = self.env.org.timezone
        if not name or name.upper() == "UTC":
            return "UTC", "+0000"
        try:
            return name, _offset_text(start, ZoneInfo(name))
        except (ZoneInfoNotFoundError, ValueError, OSError):
            self.warnings.append(
                f"org.timezone '{name}' cannot be loaded on this machine (the tzdata package "
                "is missing); devices log in UTC"
            )
            return "UTC", "+0000"

    def device(self, env_device: EnvDevice, profile: Profile) -> Device:
        """The environment device as the engine's `Device` (cached per device and product)."""
        key = (env_device.id, profile.product)
        found = self._devices.get(key)
        if found is not None:
            return found
        device = lab_device(profile, _rng(self.seed, "device", env_device.id))
        suffix = device.sicname.rpartition("..")[2]
        device.id = env_device.id
        device.hostname = env_device.hostname or env_device.id
        device.serial = env_device.serial or device.serial
        device.source_ip = env_device.source_ip or device.source_ip
        if device.sicname:
            device.sicname = f"CN={device.hostname},O={device.mgmt_hostname}..{suffix}"
        if env_device.tenant and device.tenant_id:
            device.tenant_id = _tenant_number(env_device.tenant)
        device.timezone, device.tz_offset = self.tz_name, self.tz_offset
        self._devices[key] = device
        return device

    def host_device(self, host: Host, agent: str, profile: Profile) -> Device:
        """The `device` of an event a host agent writes: the host itself."""
        key = (f"{host.name}.{agent}", profile.product)
        found = self._devices.get(key)
        if found is None:
            device = lab_device(profile, _rng(self.seed, "device", key[0]))
            device.id = key[0]
            device.hostname = self.fqdn(host)
            device.source_ip = host.ip
            if device.tenant_id:  # a cloud agent (Vision One) reports into the tenant's number
                family = profile.family
                tenant = next(
                    (d.tenant for d in self.env.devices if d.tenant and d.profile_family == family),
                    None,
                )
                if tenant:
                    device.tenant_id = _tenant_number(tenant)
            device.timezone, device.tz_offset = self.tz_name, self.tz_offset
            found = self._devices[key] = device
        return found

    def fqdn(self, host: Host) -> str:
        if host.fqdn:
            return host.fqdn
        suffix = self.env.org.dns_domain
        return f"{host.name}.{suffix}" if suffix else host.name

    def host_context(self, host: Host) -> dict[str, Any]:
        rng = _rng(self.seed, "host", host.name)
        return {
            "name": host.name,
            "guid": str(uuid.UUID(int=rng.getrandbits(128), version=4)),
            "ip": host.ip,
            "fqdn": self.fqdn(host),
            "machine_account": f"{host.name}$",
            "machine_sid": _sid_base(rng),
            "lsass_pid": rng.randint(500, 900),
        }

    def user_context(self, name: str) -> dict[str, Any]:
        """The user `name` (a user of the environment, or any account name) in the AD domain."""
        domain = self.env.org.ad_domain or DOMAIN
        entry = self._users.get(name.lower())
        if entry is None and name.upper() in _SERVICE_SIDS:
            return {
                "name": f"NT AUTHORITY\\{name.upper()}",
                "account": name.upper(),
                "domain": "NT AUTHORITY",
                "sid": _SERVICE_SIDS[name.upper()],
                "admin_account": self._admin_account,
                "admin_sid": self._admin_sid,
            }
        if entry is not None:
            index, user = entry
            account = user.name
            sid = user.sid or f"{self._domain_sid}-{_FIRST_RID + index}"
        else:
            account = name
            if name.lower() == "administrator":
                return self._domain_user(domain, account, f"{self._domain_sid}-{_BUILT_IN_RID}")
            digest = hashlib.sha256(name.lower().encode("utf-8")).digest()
            sid = f"{self._domain_sid}-{20000 + int.from_bytes(digest[:3], 'big') % 100000}"
        return self._domain_user(domain, account, sid)

    def _domain_user(self, domain: str, account: str, sid: str) -> dict[str, Any]:
        return {
            "name": f"{domain}\\{account}",
            "account": account,
            "domain": domain,
            "sid": sid,
            "admin_account": self._admin_account,
            "admin_sid": self._admin_sid,
        }

    def host_and_user(
        self, host: Host, subject: str | None
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """The host, and the user the event is about (`subject`, else the host's owner, else the
        SYSTEM account)."""
        return self.host_context(host), self.user_context(subject or host.owner or "SYSTEM")

    def _integrity(self, user: str | None) -> str:
        if user is None or user.upper() in _SERVICE_SIDS:
            return "System"
        entry = self._users.get(user.lower())
        return "High" if entry is not None and entry[1].privileged else "Medium"

    def _new_account(self, host: Host | None, name: str) -> dict[str, Any]:
        """`target.domain` and `target.sid` of the account an `account.change` is about.

        On a domain controller it is a domain account, with the SID its later logons have; on any
        other host it is a local one.
        """
        if host is not None and (host.role or "").lower() not in _DC_ROLES:
            rid = _rng(self.seed, "local-account", host.name, name.lower()).randint(1001, 1999)
            machine = self.host_context(host)["machine_sid"]
            return {"target.domain": host.name, "target.sid": f"{machine}-{rid}"}
        user = self.user_context(name)
        return {"target.domain": user["domain"], "target.sid": user["sid"]}

    def segment_of(self, ip: str | None, host: str | None = None) -> str | None:
        """The segment of an address (or of a named host); outside every segment is external."""
        if host is not None and (h := self._hosts.get(host.lower())) is not None and h.segment:
            return h.segment
        if ip is None:
            return None
        try:
            addr = ip_address(ip)
        except ValueError:
            return None
        for seg in self.env.segments:
            if addr in ip_network(seg.cidr):
                return seg.name
        return next((seg.name for seg in self.env.segments if seg.external), None)

    def interfaces(self, device: EnvDevice, activity: dict[str, Any]) -> dict[str, Any]:
        """`src.intf`, `src.intf_role`, `src.zone` and the `dst.*` ones for a network device.

        Each side takes the device interface connected to the segment of that side's address.
        A side whose segment has no interface on the device is left out, so the profile's
        default applies.
        """
        out: dict[str, Any] = {}
        by_segment = {}
        for name, intf in device.interfaces.items():
            by_segment.setdefault(intf.segment, (name, intf))
        for side in ("src", "dst"):
            segment = self.segment_of(activity.get(f"{side}.ip"), activity.get(f"{side}.host"))
            found = by_segment.get(segment) if segment else None
            if found is None:
                continue
            name, intf = found
            out[f"{side}.intf"] = name
            if intf.role:
                out[f"{side}.intf_role"] = intf.role
            out[f"{side}.zone"] = intf.zone or intf.segment
        return out

    def _trust(self, activity: dict[str, Any], side: str) -> int:
        """0 for an external side, 1 for a DMZ, 2 for any other (as a firewall ranks them)."""
        segment = self.segment_of(activity.get(f"{side}.ip"), activity.get(f"{side}.host"))
        role = str(activity.get(f"{side}.intf_role") or "").lower()
        if role == "wan" or any(s.external and s.name == segment for s in self.env.segments):
            return 0
        return 1 if role == "dmz" else 2

    def connection(self, device: EnvDevice, activity: dict[str, Any], key: str) -> dict[str, Any]:
        """`conn.*` of a `net.*` activity that has its `interfaces`, as `device` tracks it.

        Every record of the occurrence carries its time, so the connection lasts zero seconds.
        """
        number = _rng(self.seed, key, device.id, "conn").getrandbits(40)
        inbound = self._trust(activity, "src") < self._trust(activity, "dst")
        return connection(activity, number, inbound=inbound, timed=False)

    # -- activities ----------------------------------------------------------------------

    def _endpoint(self, out: dict[str, Any], side: str, endpoint: Endpoint) -> None:
        host = self._hosts.get((endpoint.host or "").lower())
        ip = host.ip if host is not None else str(endpoint.ip)
        out[f"{side}.ip"] = ip
        out[f"{side}.name"] = self.fqdn(host) if host is not None else ip
        if host is not None:
            out[f"{side}.host"] = host.name
            if host.owner:
                out[f"{side}.user"] = host.owner
        if endpoint.country:
            out[f"{side}.country"] = endpoint.country

    def activity(self, activity: Any, outcome: str | None, key: str) -> dict[str, Any]:
        """The `activity` mapping for one occurrence, as the device with `outcome` saw it."""
        out: dict[str, Any] = {"type": activity.type, "proto": "tcp"}
        for name, value in activity.model_dump(
            mode="json",
            exclude={"type", "src", "dst", "detect", "count", "parent_command_line"},
        ).items():
            if value is not None and not isinstance(value, dict | list):
                out[name] = value
        if outcome is not None:
            out["outcome"] = outcome
        sport = _rng(self.seed, key, "src-port").randint(*EPHEMERAL_PORTS)
        if isinstance(activity, NetConnection | NetExploit):
            self._endpoint(out, "src", activity.src)
            self._endpoint(out, "dst", activity.dst)
            out["dst.port"] = activity.port
            out["src.port"] = sport
            if isinstance(activity, NetExploit):
                out.update(http_request(out))
        elif isinstance(activity, HostNetwork):
            host = self._hosts.get(activity.host.lower())
            if host is not None:
                out["src.ip"] = host.ip
            self._endpoint(out, "dst", activity.dst)
            out["dst.port"] = activity.port
            out["src.port"] = sport
            out["image"] = activity.process
        elif activity.type == "auth.logon":
            if activity.source_ip is not None:
                out["src.ip"] = str(activity.source_ip)
        elif activity.type == "host.process":
            out["sha1"] = f"{_rng(self.seed, key, 'sha1').getrandbits(160):040X}"
            given = activity.file_info.model_dump() if activity.file_info else None
            out.update(process_info(activity.image, given))
            if activity.integrity is None:
                owner = self._hosts.get(activity.host.lower())
                out["integrity"] = self._integrity(activity.user or (owner and owner.owner))
            if activity.parent:
                out["parent.image"] = activity.parent
                out["parent.command_line"] = activity.parent_command_line or (
                    f'"{activity.parent}"' if " " in activity.parent else activity.parent
                )
        elif activity.type == "account.change":
            host = self._hosts.get(activity.host.lower())
            out.update(self._new_account(host, activity.target))
        elif activity.type == "host.file":
            out["image"] = activity.process
        if activity.detect:
            for product, value in activity.detect.items():
                out[f"detect.{product}"] = value
            out["detect"] = next(iter(activity.detect.values()))
        return out
