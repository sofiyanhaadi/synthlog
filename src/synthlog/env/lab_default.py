"""The built-in lab environment: one device per profile family."""

from __future__ import annotations

import random
import re

from pydantic import BaseModel

from synthlog.profiles.schema import Profile

_ABBREVIATIONS = {"fortigate": "fgt"}


class Device(BaseModel):
    id: str
    hostname: str
    serial: str
    source_ip: str
    timezone: str = "UTC"
    tz_offset: str = "+0000"


def _slug(product: str) -> str:
    plain = re.sub(r"[^a-z0-9]", "", product.lower())
    return _ABBREVIATIONS.get(plain, plain[:6] or "dev")


def lab_device(profile: Profile, rng: random.Random) -> Device:
    """The lab device for a profile's family, e.g. fgt-lab-01 for FortiGate."""
    slug = _slug(profile.product)
    return Device(
        id=f"{slug}-lab-01",
        hostname=f"{slug.upper()}-LAB-01",
        serial=f"{slug.upper()}{rng.getrandbits(48):012X}",
        source_ip=f"192.0.2.{rng.randint(1, 254)}",
    )
