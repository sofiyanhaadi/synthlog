"""Profile services: list, show, validate, scaffold and approve."""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

import yaml
from pydantic import ValidationError

from synthlog.config import is_packaged_library, load_config, repo_root
from synthlog.errors import InputError, ValidationFailed
from synthlog.models.profiles import (
    ApprovePreview,
    ApproveResult,
    InvalidProfile,
    ProfileDetail,
    ProfileList,
    ProfileSummary,
    ScaffoldResult,
)
from synthlog.models.validation import ValidateResult
from synthlog.profiles import loader
from synthlog.profiles.approve import approve_text, clean_reviewer
from synthlog.profiles.scaffold import SampleText, build_draft
from synthlog.profiles.schema import PROFILE_ID_RE, SAMPLE_REF_RE, Profile, check_references
from synthlog.samples import refs as sample_refs
from synthlog.validate.shape import DEFAULT_EVENTS, check_shape
from synthlog.workspace.resolve import resolve, resolve_selected

STATUSES = ("draft", "validated", "approved")


def _sources(workspace: str | None) -> tuple[Path, Path | None, str | None]:
    """Library folder, and the selected workspace's profiles folder (never auto-created)."""
    cfg = load_config()
    ref = resolve_selected(workspace)
    ws_profiles = Path(ref.path) / "profiles" if ref else None
    return cfg.library, ws_profiles, ref.name if ref else None


def _summary(item: loader.LoadedProfile) -> ProfileSummary:
    p = item.profile
    return ProfileSummary(
        id=p.id,
        family=p.family,
        vendor=p.vendor,
        product=p.product,
        log_type=p.log_type,
        version_ref=p.version_ref,
        status=p.status,
        revision=p.revision,
        approval=item.approval,
        source=item.source,
        path=str(item.path),
        sha256=item.sha256,
        representations=p.representation_names,
        event_types=[e.name for e in p.event_types],
    )


def list_profiles(workspace: str | None = None, status: str | None = None) -> ProfileList:
    if status is not None and status not in STATUSES:
        raise InputError(f"unknown status '{status}'; use one of: {', '.join(STATUSES)}")
    library, ws_profiles, ws_name = _sources(workspace)
    found, invalid = loader.discover(library, ws_profiles)
    items = [_summary(found[pid]) for pid in sorted(found)]
    if status is not None:
        items = [s for s in items if s.status == status]
    return ProfileList(
        library=str(library),
        workspace=ws_name,
        profiles=items,
        invalid=[
            InvalidProfile(path=str(b.path), id=b.profile_id, message=b.message, field=b.field)
            for b in invalid
        ],
    )


def show(profile_id: str, workspace: str | None = None) -> ProfileDetail:
    library, ws_profiles, _ = _sources(workspace)
    item = loader.get(profile_id, library, ws_profiles)
    return ProfileDetail(
        summary=_summary(item),
        profile=item.profile.model_dump(mode="json", by_alias=True, exclude_unset=True),
    )


_DRAFT_LINE = re.compile(r"(?m)^status:[ \t]*draft([ \t]*(?:#[^\r\n]*)?)(?=\r?\n|\Z)")


def mark_validated(path: Path) -> bool:
    """Rewrite a top-level `status: draft` line to `validated`, leaving other bytes alone."""
    text = path.read_bytes().decode("utf-8")
    new, count = _DRAFT_LINE.subn(r"status: validated\1", text, count=1)
    if count:
        path.write_bytes(new.encode("utf-8"))
    return bool(count)


def load_target(target: str, workspace: str | None = None) -> tuple[Path, Profile]:
    """A profile by id or YAML path."""
    library, ws_profiles, _ = _sources(workspace)
    candidate = Path(target).expanduser()
    if candidate.is_file():
        return candidate, loader.load_file(candidate)
    if target.lower().endswith((".yaml", ".yml")) or "/" in target or "\\" in target:
        raise InputError(f"profile file not found: {target}")
    item = loader.get(target, library, ws_profiles)
    return item.path, item.profile


def validate(
    target: str,
    workspace: str | None = None,
    representation: str | None = None,
    events: int = DEFAULT_EVENTS,
    mark: bool = False,
) -> ValidateResult:
    """Shape-check a profile (id or YAML path) against its reference samples."""
    path, profile = load_target(target, workspace)
    result = check_shape(
        profile,
        str(path),
        load_config().samples,
        representation=representation,
        events=events,
    )
    if mark and profile.status == "draft":
        result.marked = mark_validated(path)
    return result


# --- scaffold ---------------------------------------------------------------------------------

_REF_PREFIXES = ("elastic-integrations@", "synthlog:samples/")


def _parse_select(items: list[str]) -> dict[str, str]:
    select: dict[str, str] = {}
    for item in items:
        key, sep, value = item.partition("=")
        if not sep or not key.strip():
            raise InputError(f"invalid --select '{item}'; use key=value")
        select[key.strip()] = value
    return select


def _sample_text(arg: str, samples_dir: Path) -> SampleText:
    """Read one scaffold input: a sample ref, or a file inside the repo `samples/` folder."""
    if arg.startswith(_REF_PREFIXES):
        ref = arg
        path = sample_refs.resolve(arg, samples_dir)
    else:
        path = Path(arg).expanduser()
        if not path.is_file():
            raise InputError(f"sample file not found: {arg}", path=arg)
        root = repo_root()
        try:
            rel = path.resolve().relative_to(root.resolve() / "samples") if root else None
        except ValueError:
            rel = None
        if rel is None:
            raise InputError(
                f"'{arg}' cannot be cited in a profile: provenance must be shareable. Use an "
                "'elastic-integrations@<commit>:<path>' ref, or a file under the repo "
                "samples/ folder",
                path=arg,
            )
        ref = f"synthlog:samples/{rel.as_posix()}"
    if not SAMPLE_REF_RE.match(ref):
        raise InputError(
            f"'{ref}' is not 'elastic-integrations@<commit>:<path>' (lowercase hex commit) "
            "or 'synthlog:samples/<path>'"
        )
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise InputError(f"cannot read sample {path}: {exc}", path=str(path)) from exc
    return SampleText(ref=ref, text=text)


def scaffold(
    inputs: list[str],
    profile_id: str,
    *,
    select: list[str] | None = None,
    vendor: str | None = None,
    product: str | None = None,
    log_type: str | None = None,
    version_ref: str | None = None,
    override: bool = False,
    force: bool = False,
    workspace: str | None = None,
) -> ScaffoldResult:
    """Write a draft profile from KV, CSV, JSON, CEF, LEEF, Winlogbeat or free-text samples."""
    if not inputs:
        raise InputError("give at least one sample ref or file")
    if not PROFILE_ID_RE.match(profile_id):
        raise InputError(f"invalid --id '{profile_id}'; use vendor.product.log_type")
    cfg = load_config()
    if not override and is_packaged_library(cfg.library):
        raise InputError(
            "the profile library is the copy shipped inside the installed package and is not "
            "written to; use --override to write the draft to the active workspace's profiles/, "
            "or set 'library:' in config.yaml to a folder you can write",
            path=str(cfg.library),
        )
    texts = [_sample_text(arg, cfg.samples) for arg in inputs]
    draft = build_draft(
        texts,
        profile_id,
        select=_parse_select(select or []),
        vendor=vendor,
        product=product,
        log_type=log_type,
        version_ref=version_ref,
    )
    if override:
        base = Path(resolve(workspace).path) / "profiles"
    else:
        base = cfg.library / "_drafts"
    target = base / f"{profile_id}.yaml"
    if target.exists() and not force:
        raise InputError(f"{target} already exists; use --force to overwrite", path=str(target))
    warnings = list(draft.warnings)
    if not override and (found := loader.discover(cfg.library)[0].get(profile_id)):
        warnings.append(
            f"profile '{profile_id}' already exists at {found.path}; two library files with "
            "one id are both reported invalid until one is removed"
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(draft.text.encode("utf-8"))
    return ScaffoldResult(
        id=profile_id,
        path=str(target),
        scope="workspace" if override else "library",
        samples=draft.samples,
        fields=draft.fields,
        envelope=draft.envelope,
        single_line_fields=draft.single_line_fields,
        distinct_fields=draft.distinct_fields,
        warnings=warnings,
    )


# --- approve ----------------------------------------------------------------------------------


def _approvable(profile_id: str, workspace: str | None) -> loader.LoadedProfile:
    library, ws_profiles, _ = _sources(workspace)
    item = loader.get(profile_id, library, ws_profiles)
    if is_packaged_library(item.path):
        raise InputError(
            f"profile '{profile_id}' is shipped inside the installed package and is not changed "
            "in place; copy it to a workspace's profiles/ folder as an override and approve that",
            path=str(item.path),
        )
    status = item.profile.status
    if status != "validated":
        hint = (
            "run 'synthlog profile validate <id> --mark' first"
            if status == "draft"
            else "it is already approved"
        )
        raise InputError(f"profile '{profile_id}' has status '{status}', not 'validated'; {hint}")
    return item


def approve_preview(profile_id: str, workspace: str | None = None) -> ApprovePreview:
    """What a reviewer is about to approve: the profile summary and a fresh shape check."""
    item = _approvable(profile_id, workspace)
    check = check_shape(item.profile, str(item.path), load_config().samples)
    return ApprovePreview(summary=_summary(item), check=check)


def approve(profile_id: str, reviewer: str, workspace: str | None = None) -> ApproveResult:
    """Mark a validated profile approved (status and reviewed_by) and move it out of _drafts."""
    name = clean_reviewer(reviewer)
    item = _approvable(profile_id, workspace)
    check_shape(item.profile, str(item.path), load_config().samples)  # raises when it fails
    today = date.today()
    old = item.path
    text = approve_text(old.read_bytes().decode("utf-8"), name, today)
    try:  # the rewritten file must still load and read as approved
        data = Profile.model_validate(yaml.safe_load(text))
    except (ValidationError, yaml.YAMLError) as exc:
        raise ValidationFailed(f"approved text would not load: {exc}") from exc
    if data.status != "approved" or check_references(data):
        raise ValidationFailed("approved text would not pass the profile checks")
    new = old
    if old.parent.name == "_drafts":
        parts = profile_id.split(".")
        new = old.parent.parent.joinpath(parts[0], parts[1], f"{parts[2]}.yaml")
        if new.exists():
            raise InputError(f"cannot move the draft: {new} already exists", path=str(new))
        new.parent.mkdir(parents=True, exist_ok=True)
    new.write_bytes(text.encode("utf-8"))
    if new != old:
        old.unlink()
    return ApproveResult(
        id=profile_id,
        revision=item.profile.revision,
        reviewer=name,
        date=today.isoformat(),
        old_path=str(old),
        new_path=str(new),
    )
