"""Environment files: loading, cross-reference validation and `env check`."""

from __future__ import annotations

import ipaddress
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from pydantic import ValidationError

from synthlog.config import error_path, load_yaml_mapping
from synthlog.env.lab_default import lab_environment
from synthlog.errors import InputError, ValidationFailed
from synthlog.models.environment import (
    EnvCheckResult,
    EnvCounts,
    EnvironmentFile,
    EnvIssue,
)
from synthlog.workspace.resolve import resolve_selected

LAB_DEFAULT = "lab-default"
_SUFFIXES = (".yaml", ".yml")


def find_environment(ref: str, workspace_dir: Path) -> Path:
    """An environment file: a path (relative to the workspace, then the cwd), or the name of a
    file in the workspace's `environments/` folder (without the extension)."""
    path = Path(ref).expanduser()
    candidates = [path] if path.is_absolute() else [workspace_dir / path, Path.cwd() / path]
    if path.name == ref:  # a bare name
        candidates += [workspace_dir / "environments" / f"{ref}{ext}" for ext in _SUFFIXES]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise InputError(f"environment file not found: {ref}")


def _dotted(loc: Iterable[object]) -> str | None:
    return ".".join(str(part) for part in loc) or None


def _duplicates(items: list[str]) -> set[str]:
    return {name for name, n in Counter(item.lower() for item in items).items() if n > 1}


def check_references(env: EnvironmentFile) -> list[EnvIssue]:
    """Problems that span several entries: duplicate names, unknown references, addresses
    outside their segment. Every issue carries the field path."""
    issues: list[EnvIssue] = []

    def bad(path: str, message: str) -> None:
        issues.append(EnvIssue(path=path, message=message))

    def unique(kind: str, key: str, values: list[str]) -> None:
        dup = _duplicates(values)
        seen: set[str] = set()
        for i, value in enumerate(values):
            if value.lower() in dup and value.lower() in seen:
                bad(f"{kind}.{i}.{key}", f"duplicate {kind[:-1]} {key} '{value}'")
            seen.add(value.lower())

    unique("segments", "name", [s.name for s in env.segments])
    unique("users", "name", [u.name for u in env.users])
    unique("hosts", "name", [h.name for h in env.hosts])
    unique("devices", "id", [d.id for d in env.devices])

    networks = {s.name: ipaddress.ip_network(s.cidr) for s in env.segments}
    for i, a in enumerate(env.segments):
        for j in range(i):
            b = env.segments[j]
            if networks[a.name].version == networks[b.name].version and networks[a.name].overlaps(
                networks[b.name]
            ):
                bad(f"segments.{i}.cidr", f"{a.cidr} overlaps segment '{b.name}' ({b.cidr})")

    users = {u.name.lower() for u in env.users}
    seen_ips: dict[str, str] = {}
    for i, host in enumerate(env.hosts):
        if host.owner is not None and host.owner.lower() not in users:
            bad(f"hosts.{i}.owner", f"unknown user '{host.owner}'")
        if host.ip in seen_ips:
            bad(f"hosts.{i}.ip", f"address {host.ip} is already used by host '{seen_ips[host.ip]}'")
        seen_ips.setdefault(host.ip, host.name)
        for k, agent in enumerate(host.agents):
            if host.agents.index(agent) != k:
                bad(f"hosts.{i}.agents.{k}", f"duplicate agent '{agent}'")
        if not networks:
            continue
        ip = ipaddress.ip_address(host.ip)
        if host.segment is not None:
            if host.segment not in networks:
                bad(f"hosts.{i}.segment", f"unknown segment '{host.segment}'")
            elif ip not in networks[host.segment]:
                bad(f"hosts.{i}.ip", f"{host.ip} is not in segment '{host.segment}'")
        elif not any(ip in net for net in networks.values()):
            bad(f"hosts.{i}.ip", f"{host.ip} is not in any segment")

    for i, device in enumerate(env.devices):
        for name, interface in device.interfaces.items():
            if interface.segment not in networks:
                bad(
                    f"devices.{i}.interfaces.{name}.segment",
                    f"unknown segment '{interface.segment}'",
                )
    return issues


def _warnings(env: EnvironmentFile) -> list[str]:
    return [
        f"device '{d.id}' is inline but has no interfaces"
        for d in env.devices
        if d.inline and not d.interfaces
    ]


def _counts(env: EnvironmentFile) -> EnvCounts:
    return EnvCounts(
        segments=len(env.segments),
        hosts=len(env.hosts),
        users=len(env.users),
        devices=len(env.devices),
    )


def _parse(path: Path) -> EnvironmentFile:
    data = load_yaml_mapping(path)
    try:
        return EnvironmentFile.model_validate(data)
    except ValidationError as exc:
        issues = [
            EnvIssue(path=_dotted(e["loc"]), message=e["msg"].removeprefix("Value error, "))
            for e in exc.errors()
        ]
        first = issues[0]
        raise ValidationFailed(
            f"{path.name}: {first.message}",
            path=error_path(exc),
            data={"issues": [i.model_dump() for i in issues]},
        ) from exc


def load_environment(ref: str, workspace_dir: Path) -> EnvironmentFile:
    """Read an environment file and check its cross-references (ValidationFailed on a problem)."""
    path = find_environment(ref, workspace_dir)
    env = _parse(path)
    _raise_on(path.name, check_references(env))
    return env


def _raise_on(name: str, issues: list[EnvIssue]) -> None:
    if issues:
        raise ValidationFailed(
            f"{name}: {issues[0].message}",
            path=issues[0].path,
            data={"issues": [i.model_dump() for i in issues]},
        )


def source_ips_from(ref: str | None, workspace_dir: Path) -> dict[str, str] | None:
    """Device id or hostname (lower case) to `source_ip` from `--env`, or None without one."""
    if ref is None:
        return None
    return load_environment(ref, workspace_dir).source_ips()


def check(ref: str | None, workspace: str | None = None) -> EnvCheckResult:
    """`env check`: a path, a name in `environments/`, or `lab-default` (the default)."""
    if ref is None or ref == LAB_DEFAULT:
        env, source = lab_environment(), LAB_DEFAULT
    else:
        selected = resolve_selected(workspace)
        workspace_dir = Path(selected.path) if selected else Path.cwd()
        path = find_environment(ref, workspace_dir)
        env, source = _parse(path), str(path)
    _raise_on(source if ref else LAB_DEFAULT, check_references(env))
    return EnvCheckResult(id=env.id, source=source, counts=_counts(env), warnings=_warnings(env))
