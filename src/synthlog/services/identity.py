"""Sender identity for `fire` and `replay`: `--identity default|bind`."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from synthlog.env.lab_default import Device
from synthlog.errors import InputError
from synthlog.models.fire import PlanDevice
from synthlog.models.identity import IdentityDevice, IdentityPlan
from synthlog.output.identity import is_local_address
from synthlog.output.sinks import Sink

DEFAULT, BIND = "default", "bind"
HINT = "see 'synthlog doctor --identity --env <file>' for what is missing and how to add it"


def parse_identity(value: str | None) -> str:
    mode = (value or DEFAULT).strip().lower()
    if mode not in (DEFAULT, BIND):
        raise InputError(f"unknown --identity '{value}'; use default or bind")
    return mode


def supports_bind(sink: Sink) -> bool:
    return bool(getattr(sink, "supports_bind", False))


def bind_warning(sink: Sink) -> str:
    return (
        f"--identity bind has no effect with a {sink.type} sink; "
        "it applies to syslog and http targets only"
    )


def plan_identity(
    mode: str, sink: Sink, devices: Iterable[Device | PlanDevice], *, check: bool = False
) -> IdentityPlan:
    """What `mode` means for these devices on this sink. `check` also tests the addresses."""
    if mode == DEFAULT:
        return IdentityPlan(mode=DEFAULT)
    applied = supports_bind(sink)
    return IdentityPlan(
        mode=BIND,
        applied=applied,
        devices=[
            IdentityDevice(
                id=d.id,
                hostname=d.hostname,
                source_ip=d.source_ip,
                local=is_local_address(d.source_ip) if check and applied else None,
            )
            for d in devices
        ],
    )


def apply_identity(
    plan: IdentityPlan, sink: Sink, devices: Iterable[Device | PlanDevice]
) -> list[str]:
    """Check the addresses, then configure the sink. Returns warnings.

    Raises InputError (exit 2) before anything is sent when a source address is not local.
    """
    hosts = {d.id: d.hostname for d in devices}
    configure = getattr(sink, "configure", None)
    if plan.mode != BIND:
        if configure is not None:
            configure(hosts, None)
        return []
    if not plan.applied:
        return [bind_warning(sink)]
    missing = [d for d in plan.devices if not d.local]
    if missing:
        listing = ", ".join(f"{d.source_ip} ({d.id})" for d in missing)
        raise InputError(
            f"--identity bind: {len(missing)} source address(es) are not on this machine: "
            f"{listing}; {HINT}"
        )
    configure(hosts, {d.id: d.source_ip for d in plan.devices})  # type: ignore[misc]
    return []


def identity_record(plan: IdentityPlan) -> dict[str, Any]:
    """The `identity` block of run.json."""
    record: dict[str, Any] = {"mode": plan.mode}
    if plan.mode == BIND:
        record["applied"] = plan.applied
        record["devices"] = [{"id": d.id, "source_ip": d.source_ip} for d in plan.devices]
    return record
