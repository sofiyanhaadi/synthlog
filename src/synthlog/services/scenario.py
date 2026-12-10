"""Scenario files: loading and `scenario check` (SPEC 4.4.3 and 4.4.4).

`check` validates a scenario against its environment and prints how every activity would be
recorded. It uses the profiles `fire` would use: library plus workspace overrides, approved and
unchanged since approval (`allow_draft` lifts that). A profile left out for that reason is named
in a warning, since it is the likely cause of an activity nobody records.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from synthlog.config import load_config, load_yaml_mapping
from synthlog.env.lab_default import lab_environment
from synthlog.errors import InputError, ValidationFailed
from synthlog.models.environment import EnvironmentFile
from synthlog.models.scenario import (
    BackgroundRow,
    RoutingRow,
    ScenarioCheckResult,
    ScenarioCounts,
    ScenarioIssue,
)
from synthlog.profiles import loader
from synthlog.profiles.schema import Profile, ValueSpec, nested_specs
from synthlog.scenario.activity import Endpoint, NetConnection, NetExploit
from synthlog.scenario.background import offset_minutes, preview_background
from synthlog.scenario.context import ScenarioContext
from synthlog.scenario.detect import DETECT_PRODUCTS, detect_alerts, model_entries
from synthlog.scenario.router import AGENT_PROFILES, Observation, RouteError, Router
from synthlog.scenario.schema import Scenario
from synthlog.services import environment as environment_service
from synthlog.workspace import isolation
from synthlog.workspace.resolve import resolve

_SUFFIXES = (".yaml", ".yml")
_DOCUMENTATION = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)


def find_scenario(ref: str, workspace_dir: Path) -> Path:
    """A scenario file: a path (relative to the workspace, then the cwd), or the name of a file
    in the workspace's `scenarios/` folder (without the extension)."""
    path = Path(ref).expanduser()
    candidates = [path] if path.is_absolute() else [workspace_dir / path, Path.cwd() / path]
    if path.name == ref:  # a bare name
        candidates += [workspace_dir / "scenarios" / f"{ref}{ext}" for ext in _SUFFIXES]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise InputError(f"scenario file not found: {ref}")


def _loc_path(loc: Iterable[Any], data: Any) -> str | None:
    """`steps.0.activities.0.dst.host` from a Pydantic error location. Segments that are not in
    the input are union tags (`net.exploit`) and are dropped, except a last one, which names a
    missing key."""
    parts: list[str] = []
    node = data
    keys = list(loc)
    for i, seg in enumerate(keys):
        key = "from" if seg == "from_" else seg
        if isinstance(seg, int) and isinstance(node, list) and 0 <= seg < len(node):
            parts.append(str(seg))
            node = node[seg]
        elif isinstance(node, dict) and key in node:
            parts.append(str(key))
            node = node[key]
        elif i == len(keys) - 1:
            parts.append(str(key))
    return ".".join(parts) or None


def raise_on(name: str, issues: list[ScenarioIssue]) -> None:
    if issues:
        raise ValidationFailed(
            f"{name}: {issues[0].message}",
            path=issues[0].path,
            data={"issues": [i.model_dump() for i in issues]},
        )


def load_scenario(path: Path) -> Scenario:
    """Read and validate a scenario file (ValidationFailed with the field path on a problem)."""
    data = load_yaml_mapping(path)
    try:
        return Scenario.model_validate(data)
    except ValidationError as exc:
        issues = [
            ScenarioIssue(
                path=_loc_path(e["loc"], data), message=e["msg"].removeprefix("Value error, ")
            )
            for e in exc.errors()
        ]
        raise_on(path.name, issues)
        raise  # unreachable: a ValidationError always has an error


def _reference_issues(scenario: Scenario, env: EnvironmentFile) -> list[ScenarioIssue]:
    """Names the scenario uses that the environment does not have."""
    issues: list[ScenarioIssue] = []
    segments = {s.name for s in env.segments}
    roles = {h.role.lower() for h in env.hosts if h.role}
    devices = {d.id for d in env.devices}
    for i, item in enumerate(scenario.background):
        for field, name in item.segments:
            if name not in segments:
                issues.append(
                    ScenarioIssue(
                        path=f"background.{i}.{field}", message=f"unknown segment '{name}'"
                    )
                )
        if item.role is not None and item.role.lower() not in roles:
            issues.append(
                ScenarioIssue(
                    path=f"background.{i}.hosts", message=f"no host has role '{item.role}'"
                )
            )
    for key in ("steps", "red_herrings"):
        for i, moment in enumerate(getattr(scenario, key)):
            for device in moment.raw:
                if device not in devices:
                    issues.append(
                        ScenarioIssue(
                            path=f"{key}.{i}.raw.{device}", message=f"unknown device '{device}'"
                        )
                    )
    return issues


def _usable(item: loader.LoadedProfile, allow_draft: bool) -> bool:
    if allow_draft:
        return True
    return item.profile.status == "approved" and item.approval != "modified"


def _skipped_warnings(skipped: list[loader.LoadedProfile], env: EnvironmentFile) -> list[str]:
    families = {d.profile_family for d in env.devices if d.profile_family}
    agent_profiles = {p for h in env.hosts for a in h.agents for p in AGENT_PROFILES.get(a, ())}
    agent_profiles |= {
        d.profile_id
        for d in DETECT_PRODUCTS.values()
        if any(d.agent in h.agents for h in env.hosts)
    }
    warnings = []
    for item in skipped:
        profile = item.profile
        if profile.family not in families and profile.id not in agent_profiles:
            continue
        reason = (
            f"has status '{profile.status}'"
            if profile.status != "approved"
            else "changed after it was approved"
        )
        warnings.append(
            f"profile {profile.id} {reason}; it is left out of the routing "
            "(fire and run refuse it without --allow-draft)"
        )
    return warnings


def _address_kind(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Why GeoIP cannot place the address, or None for a public one."""
    if ip.is_global:
        return None
    if any(ip in net for net in _DOCUMENTATION):
        return "documentation address"
    if ip.is_private and not (ip.is_loopback or ip.is_link_local):
        return "private address"
    return "reserved address"


def country_warnings(router: Router, act: NetConnection | NetExploit, path: str) -> list[str]:
    warnings = []
    for side in ("src", "dst"):
        endpoint: Endpoint = getattr(act, side)
        if endpoint.country is None:
            continue
        ip = endpoint.ip or ipaddress.ip_address(router.host(endpoint.host or "", path).ip)
        kind = _address_kind(ip)
        if kind is not None:
            warnings.append(
                f"{path}.{side}.country: country '{endpoint.country}' is set on {ip}, a {kind}; "
                "GeoIP in the SIEM will not return that country"
            )
    return warnings


def _cve_pools(profile: Profile, observation: Observation) -> dict[str, set[str]]:
    """Pools of the profile that pick an entry by the activity's CVE, with the attribute that
    holds the CVE."""
    specs: list[ValueSpec] = [*profile.fields, *observation.set.values()]
    for event in profile.event_types:
        specs += event.set.values()
    pools: dict[str, set[str]] = {}
    for top in specs:
        for part in nested_specs(top):
            if part.pool is None:
                continue
            for attr, ref in part.match.items():
                if ref == "activity.cve":
                    pools.setdefault(part.pool, set()).add(attr)
    return pools


class PoolWarnings:
    """Warnings about the pool entries the exploit activities will draw, once per entry."""

    def __init__(self, profiles: dict[str, loader.LoadedProfile]) -> None:
        self._profiles = profiles
        self._seen: set[tuple[str, ...]] = set()
        self.warnings: list[str] = []

    def _add(self, key: tuple[str, ...], message: str) -> None:
        if key not in self._seen:
            self._seen.add(key)
            self.warnings.append(message)

    def check(self, act: NetExploit, observation: Observation, path: str) -> None:
        if not act.cve:
            return
        profile = self._profiles[observation.profile_id].profile
        who = f"device {observation.observer} ({profile.id})"
        for pool, attrs in sorted(_cve_pools(profile, observation).items()):
            entries = [
                item
                for item in profile.pools.get(pool, [])
                if any(str((item.model_extra or {}).get(a)) == act.cve for a in attrs)
            ]
            if not entries:
                self._add(
                    ("none", observation.profile_id, pool, act.cve),
                    f"{path}: {act.cve} has no entry in pool '{pool}' of profile {profile.id}, "
                    f"which {who} logs with; its signature fields will be empty. Add an entry "
                    "to a workspace override of the profile",
                )
            for item in entries:
                name = (item.model_extra or {}).get("name") or item.label
                base = (observation.profile_id, pool, act.cve, item.label)
                if not item.verified:
                    self._add(
                        ("unverified", *base),
                        f"{path}: {who} uses pool entry '{name}' for {act.cve} with "
                        "verified: false; its signature name and ID were not checked with the "
                        "vendor",
                    )
                if item.synthetic:
                    self._add(
                        ("synthetic", *base),
                        f"{path}: {who} uses synthetic pool entry '{name}' for {act.cve} "
                        "(synthetic: true); SIEM rules matching the real signature will not fire",
                    )

    def check_detect(
        self, product: str, model: object, observation: Observation, path: str
    ) -> None:
        """Unverified and synthetic pool entries of the detection model an alert will use."""
        spec = DETECT_PRODUCTS[product]
        loaded = self._profiles[observation.profile_id]
        who = f"{product} alert on {observation.observer} ({observation.profile_id})"
        for item in model_entries(loaded, spec, model):
            base = (observation.profile_id, spec.pool, str(model), item.label)
            if not item.verified:
                self._add(
                    ("unverified", *base),
                    f"{path}: {who} uses pool entry '{item.label}' with verified: false; its "
                    "detection model name was not checked with the vendor",
                )
            if item.synthetic:
                self._add(
                    ("synthetic", *base),
                    f"{path}: {who} uses synthetic pool entry '{item.label}' "
                    "(synthetic: true); SIEM rules matching the real model will not fire",
                )


def _selected_environment(
    scenario: Scenario, env_ref: str | None, workspace_dir: Path
) -> tuple[EnvironmentFile, Path]:
    if (env_ref or scenario.environment) == environment_service.LAB_DEFAULT:
        # The built-in lab environment (a reserved name, as in `env check`), not a file.
        return lab_environment(), Path(environment_service.LAB_DEFAULT)
    if env_ref:  # typed on the command line: any path is fine
        ref = env_ref
        path = environment_service.find_environment(ref, workspace_dir)
    else:  # written in the scenario file: it must stay inside the workspace
        ref = scenario.environment
        path = isolation.find_inside(
            ref,
            workspace_dir,
            field="environment",
            subdir="environments",
            find=environment_service.find_environment,
        )
    return environment_service.load_environment(str(path), workspace_dir), path


@dataclass
class Prepared:
    """A scenario, its environment and the router over the profiles `fire` would use."""

    path: Path
    scenario: Scenario
    environment: EnvironmentFile
    env_path: Path
    usable: dict[str, loader.LoadedProfile]
    router: Router
    warnings: list[str]  # profiles left out of the routing


def prepare(
    ref: str, *, env: str | None, workspace_dir: Path, allow_draft: bool = False
) -> Prepared:
    """Load and validate a scenario against its environment and build the router."""
    path = find_scenario(ref, workspace_dir)
    scenario = load_scenario(path)
    environment, env_path = _selected_environment(scenario, env, workspace_dir)
    raise_on(path.name, _reference_issues(scenario, environment))
    found, _invalid = loader.discover(load_config().library, workspace_dir / "profiles")
    usable = {pid: item for pid, item in found.items() if _usable(item, allow_draft)}
    skipped = [item for pid, item in found.items() if pid not in usable]
    router = Router(environment, [item.profile for item in usable.values()])
    return Prepared(
        path,
        scenario,
        environment,
        env_path,
        usable,
        router,
        _skipped_warnings(skipped, environment),
    )


def check(
    ref: str,
    *,
    env: str | None = None,
    workspace: str | None = None,
    allow_draft: bool = False,
) -> ScenarioCheckResult:
    """`scenario check`: validate against the environment, then route every activity."""
    workspace_dir = Path(resolve(workspace).path)
    prepared = prepare(ref, env=env, workspace_dir=workspace_dir, allow_draft=allow_draft)
    path, scenario = prepared.path, prepared.scenario
    usable, router = prepared.usable, prepared.router

    rows: list[RoutingRow] = []
    issues: list[ScenarioIssue] = []
    warnings = list(prepared.warnings)
    pools = PoolWarnings(usable)
    activities = 0
    for key, label in (("steps", "attack"), ("red_herrings", "benign")):
        for i, moment in enumerate(getattr(scenario, key)):
            for j, act in enumerate(moment.activities):
                activities += 1
                where = f"{key}.{i}.activities.{j}"
                try:
                    result = router.route(act, where)
                    detected = detect_alerts(router, act, usable, where)
                except RouteError as exc:
                    issues.append(ScenarioIssue(path=exc.path, message=str(exc)))
                    continue
                result.alerts = detected.alerts
                result.warnings += detected.warnings
                base = {"id": moment.id, "label": label, "index": j, "type": act.type}
                if not result.observations and not result.alerts:
                    rows.append(RoutingRow(**base, count=act.count))
                rows += [
                    RoutingRow(
                        **base,
                        count=act.count,
                        observer=o.observer,
                        profile=o.profile_id,
                        event_type=o.event_type,
                        outcome=o.outcome,
                    )
                    for o in result.observations
                ]
                rows += [
                    RoutingRow(
                        **base,
                        count=1,  # one alert per activity, whatever its count
                        observer=o.observer,
                        profile=o.profile_id,
                        event_type=o.event_type,
                        outcome=o.outcome,
                    )
                    for o in result.alerts
                ]
                warnings += result.warnings
                for o in result.alerts:
                    for name, model in (act.detect or {}).items():
                        if DETECT_PRODUCTS[name].profile_id == o.profile_id:
                            pools.check_detect(name, model, o, where)
                if isinstance(act, NetConnection | NetExploit):
                    warnings += country_warnings(router, act, where)
                if isinstance(act, NetExploit):
                    for o in result.observations:
                        pools.check(act, o, where)
    raise_on(path.name, issues)
    zone = ScenarioContext(prepared.environment, scenario.seed, scenario.start)
    preview = preview_background(
        scenario, prepared.environment, router, offset_minutes(zone.tz_offset)
    )
    return ScenarioCheckResult(
        id=scenario.id,
        source=str(path),
        environment=str(prepared.env_path),
        start=scenario.start.isoformat(),
        duration=scenario.duration,
        counts=ScenarioCounts(
            steps=len(scenario.steps),
            red_herrings=len(scenario.red_herrings),
            background=len(scenario.background),
            activities=activities,
        ),
        routing=rows,
        background=[BackgroundRow(**row) for row in preview.rows],
        warnings=[*warnings, *pools.warnings, *preview.warnings],
    )
