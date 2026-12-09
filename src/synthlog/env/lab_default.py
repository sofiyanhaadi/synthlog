"""The built-in lab environment: one device per profile family, and a few hosts and users.

FortiGate `fgt-lab-01`, PAN-OS `pa-lab-01`, the Check Point gateway `cp-gw-01`, which is
managed by `CP-MGMT-01`, and the Vision One tenant `v1-tenant-01`. The endpoint hosts and the
domain users (`host` and `user` in a profile) are what a product that names endpoints, such as
an XDR alert, points at.
"""

from __future__ import annotations

import random
import re
import uuid
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel

from synthlog.profiles.schema import Profile

_ABBREVIATIONS = {
    "fortigate": "fgt",
    "panos": "pa",
    "checkpointfirewall": "cp",
    "trendmicrovisionone": "v1",
}
_ROLES = {"cp": "gw", "v1": "tenant"}  # device role in the name; everything else is a "lab" box
_MGMT = {"cp": "CP-MGMT-01"}  # management server of a managed gateway


class Device(BaseModel):
    id: str
    hostname: str
    serial: str
    source_ip: str
    timezone: str = "UTC"
    tz_offset: str = "+0000"
    mgmt_hostname: str = ""  # management server, for managed gateways
    sicname: str = ""  # secure internal communication name, `CN=<host>,O=<mgmt>..<suffix>`
    procid: int = 0  # PID of the log-sending process (RFC 5424 PROCID)
    tenant_id: str = ""  # cloud tenant (Vision One customer) number, five digits


def _slug(product: str) -> str:
    plain = re.sub(r"[^a-z0-9]", "", product.lower())
    return _ABBREVIATIONS.get(plain, plain[:6] or "dev")


def _serial(slug: str, rng: random.Random) -> str:
    if slug == "pa":  # PAN-OS: 12 digits starting 0132, like real hardware serials
        return f"0132{rng.randrange(10**8):08d}"
    return f"{slug.upper()}{rng.getrandbits(48):012X}"


def lab_device(profile: Profile, rng: random.Random, name: str | None = None) -> Device:
    """The lab device for a profile's family, e.g. fgt-lab-01 (FortiGate), cp-gw-01.

    `name` (a stream's `device`) replaces the generated id and hostname.
    """
    slug = _slug(profile.product)
    role = _ROLES.get(slug, "lab")
    device = Device(
        id=name or f"{slug}-{role}-01",
        hostname=name or f"{slug.upper()}-{role.upper()}-01",
        serial=_serial(slug, rng),
        source_ip=f"192.0.2.{rng.randint(1, 254)}",
    )
    if mgmt := _MGMT.get(slug):
        suffix = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=6))
        device.mgmt_hostname = mgmt
        device.sicname = f"CN={device.hostname},O={mgmt}..{suffix}"
        device.procid = rng.randint(1000, 32000)
    if slug == "v1":
        device.tenant_id = str(rng.randint(10000, 99999))
    return device


def override_source_ip(device: Device, source_ips: Mapping[str, str] | None) -> Device:
    """Set the device's `source_ip` from a map keyed by lower-cased id or hostname, if listed."""
    if source_ips:
        ip = source_ips.get(device.id.lower()) or source_ips.get(device.hostname.lower())
        if ip:
            device.source_ip = ip
    return device


DOMAIN = "EXAMPLECORP"
DNS_SUFFIX = "corp.example.com"
ADMIN_ACCOUNT = "it.admin"
_ADMIN_RID = 1121  # the domain administrator account's relative id
_DEPARTMENTS = ("finance", "hr", "sales", "it", "legal", "ops")


def _sid_base(rng: random.Random) -> str:
    """`S-1-5-21-a-b-c`: the prefix of a domain or machine SID."""
    return "S-1-5-21-" + "-".join(str(rng.randrange(10**9, 4 * 10**9)) for _ in range(3))


class LabEntities:
    """A few endpoints and domain users of the lab (RFC 1918 addresses), built from the seed.

    Host `i` belongs to user `i`. `host` has `name`, `guid`, `ip`, and for Windows events
    `fqdn`, `machine_account` (`NAME$`), `machine_sid` (the local account database) and
    `lsass_pid`. `user` has `name`
    (domain and account joined by a backslash), `account`, `domain`, `sid` (the domain SID plus
    the user's RID), and the lab's domain administrator as `admin_account` and `admin_sid`.
    The user and host names come from their own generator, and the Windows values from another,
    so asking for them never changes the random stream of a run.
    """

    def __init__(self, seed: int, count: int = len(_DEPARTMENTS)) -> None:
        rng = random.Random(f"{seed}/lab-entities")
        ids = random.Random(f"{seed}/lab-windows")
        domain_sid = _sid_base(ids)
        self.hosts: list[dict[str, Any]] = []
        self.users: list[dict[str, Any]] = []
        for i, department in enumerate(_DEPARTMENTS[:count]):
            account = f"{department}.user{rng.randint(1, 49):02d}"
            self.users.append(
                {
                    "name": f"{DOMAIN}\\{account}",
                    "account": account,
                    "domain": DOMAIN,
                    "sid": f"{domain_sid}-{1104 + i}",
                    "admin_account": ADMIN_ACCOUNT,
                    "admin_sid": f"{domain_sid}-{_ADMIN_RID}",
                }
            )
            name = f"{department[:3].upper()}-LT-{rng.randint(1, 999):04d}"
            self.hosts.append(
                {
                    "name": name,
                    "guid": str(uuid.UUID(int=rng.getrandbits(128), version=4)),
                    "ip": f"10.20.{30 + i}.{rng.randint(10, 250)}",
                    "fqdn": f"{name}.{DNS_SUFFIX}",
                    "machine_account": f"{name}$",
                    "machine_sid": _sid_base(ids),
                    "lsass_pid": ids.randint(500, 900),
                }
            )

    def pick(self, index: int) -> tuple[dict[str, Any], dict[str, Any]]:
        """The host and its user for event number `index` (cycles through the lab)."""
        i = index % len(self.hosts)
        return self.hosts[i], self.users[i]
