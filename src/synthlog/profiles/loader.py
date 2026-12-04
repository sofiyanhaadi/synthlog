"""Find and load profiles from the shared library and from a workspace's overrides."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import ValidationError

from synthlog.errors import InputError, ValidationFailed
from synthlog.profiles.approve import approval_state
from synthlog.profiles.schema import Profile, check_references

Source = Literal["library", "workspace"]


@dataclass(frozen=True)
class LoadedProfile:
    profile: Profile
    path: Path
    source: Source
    sha256: str
    approval: str | None = None  # intact, modified or unhashed (approved profiles only)


@dataclass(frozen=True)
class InvalidFile:
    path: Path
    profile_id: str | None  # the id the file declares, when readable
    message: str
    field: str | None


def format_loc(loc: tuple[Any, ...], data: Any) -> str | None:
    """Turn a Pydantic error location into `fields[3].gen`.

    Segments that are not in the input are union or discriminator tags (`kv`, `ValueSpec`)
    and are dropped, except a trailing one, which names a missing required key.
    """
    parts: list[str] = []
    node = data
    for i, seg in enumerate(loc):
        key = "from" if seg == "from_" else seg
        if isinstance(seg, int) and isinstance(node, list) and 0 <= seg < len(node):
            parts.append(f"[{seg}]")
            node = node[seg]
        elif isinstance(node, dict) and key in node:
            parts.append(f".{key}" if parts else str(key))
            node = node[key]
        elif i == len(loc) - 1 and isinstance(key, str):
            parts.append(f".{key}" if parts else key)
    return "".join(parts) or None


def _read(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValidationFailed(f"{path.name}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ValidationFailed(f"{path.name}: expected a mapping at the top level")
    return data


def load_file(path: Path) -> Profile:
    """Parse and fully validate one profile file."""
    data = _read(path)
    try:
        profile = Profile.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        message = first["msg"].removeprefix("Value error, ")
        raise ValidationFailed(
            f"{path.name}: {message}", path=format_loc(tuple(first["loc"]), data)
        ) from exc
    issues = check_references(profile)
    if issues:
        raise ValidationFailed(f"{path.name}: {issues[0].message}", path=issues[0].path)
    return profile


def _declared_id(path: Path) -> str | None:
    try:
        value = _read(path).get("id")
    except ValidationFailed:
        return None
    return value if isinstance(value, str) else None


def _scan(folder: Path | None, source: Source) -> tuple[list[LoadedProfile], list[InvalidFile]]:
    loaded: list[LoadedProfile] = []
    invalid: list[InvalidFile] = []
    if folder is None or not folder.is_dir():
        return loaded, invalid
    for path in sorted(folder.rglob("*.yaml")):
        try:
            profile = load_file(path)
        except ValidationFailed as exc:
            invalid.append(InvalidFile(path, _declared_id(path), exc.message, exc.path))
            continue
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        reviewed = profile.provenance.reviewed_by
        state = approval_state(
            raw.decode("utf-8"), profile.status, reviewed.sha256 if reviewed else None
        )
        loaded.append(
            LoadedProfile(profile=profile, path=path, source=source, sha256=digest, approval=state)
        )
    return loaded, invalid


def discover(
    library: Path, workspace_profiles: Path | None = None
) -> tuple[dict[str, LoadedProfile], list[InvalidFile]]:
    """All valid profiles by id (workspace overrides win) plus the files that failed."""
    found: dict[str, LoadedProfile] = {}
    invalid: list[InvalidFile] = []
    sources: list[tuple[Path | None, Source]] = [
        (library, "library"),
        (workspace_profiles, "workspace"),
    ]
    for folder, source in sources:
        loaded, bad = _scan(folder, source)
        invalid += bad
        seen: dict[str, Path] = {}
        for item in loaded:
            pid = item.profile.id
            if pid in seen:
                message = f"duplicate profile id '{pid}', also in {seen[pid]}"
                invalid.append(InvalidFile(item.path, pid, message, "id"))
                continue
            seen[pid] = item.path
            found[pid] = item  # a workspace override replaces the library entry
    return found, invalid


def get(profile_id: str, library: Path, workspace_profiles: Path | None = None) -> LoadedProfile:
    """One profile by id. A broken file declaring that id fails with its validation error."""
    found, invalid = discover(library, workspace_profiles)
    if profile_id in found:
        return found[profile_id]
    for bad in invalid:
        if bad.profile_id == profile_id:
            raise ValidationFailed(bad.message, path=bad.field)
    raise InputError(f"unknown profile '{profile_id}'; see 'synthlog profile list'")
