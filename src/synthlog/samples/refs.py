"""Sample references: `elastic-integrations@<commit>:<path>` and `synthlog:samples/<path>`."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from synthlog.config import repo_root
from synthlog.errors import InputError
from synthlog.samples.manifest import SOURCE

_ELASTIC = re.compile(rf"^{SOURCE}@([0-9a-fA-F]{{7,40}}):(.+)$")
_BUNDLED_PREFIX = "synthlog:samples/"


def _relative(raw: str, ref: str) -> PurePosixPath:
    rel = PurePosixPath(raw.replace("\\", "/"))
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise InputError(f"invalid path in sample ref '{ref}'")
    return rel


def resolve(ref: str, samples_dir: Path) -> Path:
    """Map a sample ref to an existing local file."""
    match = _ELASTIC.match(ref)
    if match:
        return _resolve_elastic(ref, match.group(1).lower(), match.group(2), samples_dir)
    if ref.startswith(_BUNDLED_PREFIX):
        return _resolve_bundled(ref, ref[len(_BUNDLED_PREFIX) :])
    raise InputError(
        f"unsupported sample ref '{ref}'; use '{SOURCE}@<commit>:<path>' or "
        f"'{_BUNDLED_PREFIX}<path>'"
    )


def _resolve_elastic(ref: str, prefix: str, raw: str, samples_dir: Path) -> Path:
    rel = _relative(raw, ref)
    base = samples_dir / SOURCE
    commits = (
        sorted(d for d in base.iterdir() if d.is_dir() and d.name.lower().startswith(prefix))
        if base.is_dir()
        else []
    )
    package = rel.parts[1] if len(rel.parts) > 1 and rel.parts[0] == "packages" else "<package>"
    hint = f"run 'synthlog samples fetch --only {package}'"
    if not commits:
        raise InputError(f"no fetched samples for commit '{prefix}'; {hint}")
    if len(commits) > 1:
        names = ", ".join(d.name for d in commits)
        raise InputError(f"commit prefix '{prefix}' is ambiguous ({names}); use a longer prefix")
    target = commits[0].joinpath(*rel.parts)
    if not target.is_file():
        raise InputError(f"sample not found: {target}; {hint}", path=str(target))
    return target


def _resolve_bundled(ref: str, raw: str) -> Path:
    rel = _relative(raw, ref)
    root = repo_root()
    if root is None:
        raise InputError("bundled samples are only available in a source checkout")
    target = root.joinpath("samples", *rel.parts)
    if not target.is_file():
        raise InputError(f"sample not found: {target}", path=str(target))
    return target
