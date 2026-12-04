"""Download pinned Elastic pipeline samples from raw.githubusercontent.com into a local cache."""

from __future__ import annotations

import os
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

from synthlog.errors import InputError
from synthlog.samples.manifest import SOURCE, license_paths, package_paths

RAW_BASE = "https://raw.githubusercontent.com"
MAX_WORKERS = 8
TIMEOUT = 30.0
RETRIES = 2
RETRY_DELAY = 0.5

_NOTE = """\
# Source of the cached samples

- Repository: https://github.com/{repo}
- Commit: {commit}
- Downloaded (UTC): {date}

These files are copied unmodified from the repository above. They are covered by the
Elastic License 2.0 (see the license files stored next to this one) unless a file or
folder states otherwise. They are not part of synthlog and are not redistributed with it.
"""


def make_client() -> httpx.Client:
    return httpx.Client(timeout=TIMEOUT, follow_redirects=True)


def _safe_target(root: Path, upstream: str) -> Path:
    rel = PurePosixPath(upstream)
    if rel.is_absolute() or ".." in rel.parts:
        raise InputError(f"unsafe sample path: {upstream}")
    return root.joinpath(*rel.parts)


def _download(client: httpx.Client, url: str) -> bytes:
    last: Exception | None = None
    for attempt in range(RETRIES + 1):
        if attempt:
            time.sleep(RETRY_DELAY * attempt)
        try:
            resp = client.get(url)
        except httpx.TransportError as exc:
            last = exc
            continue
        if resp.status_code == 200:
            return resp.content
        last = httpx.HTTPStatusError(
            f"HTTP {resp.status_code}", request=resp.request, response=resp
        )
        if resp.status_code < 500 and resp.status_code != 429:
            break  # permanent client error: retrying will not help
    assert last is not None
    raise last


def _write_atomic(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def fetch_files(
    client: httpx.Client, repo: str, commit: str, dest: Path, paths: list[str], force: bool
) -> tuple[int, int, list[str]]:
    """Fetch `paths`; returns (downloaded, skipped, failed upstream paths)."""

    def one(upstream: str) -> str:
        target = _safe_target(dest, upstream)
        if not force and target.is_file() and target.stat().st_size > 0:
            return "skipped"
        try:
            _write_atomic(target, _download(client, f"{RAW_BASE}/{repo}/{commit}/{upstream}"))
        except (httpx.HTTPError, OSError):
            return "failed"
        return "downloaded"

    unique = list(dict.fromkeys(paths))
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        outcomes = list(pool.map(one, unique))
    failed = [p for p, o in zip(unique, outcomes, strict=True) if o == "failed"]
    return outcomes.count("downloaded"), outcomes.count("skipped"), failed


def fetch(
    manifest: dict[str, Any],
    packages: list[str],
    samples_dir: Path,
    force: bool = False,
    client_factory: Callable[[], httpx.Client] | None = None,
) -> dict[str, Any]:
    """Fetch samples of `packages` plus license files; returns counts and failed paths."""
    repo, commit = manifest["repo"], manifest["commit"]
    dest = samples_dir / SOURCE / commit
    paths = [p for pkg in packages for p in package_paths(manifest, pkg)]
    paths += license_paths(manifest)
    with (client_factory or make_client)() as client:
        downloaded, skipped, failed = fetch_files(client, repo, commit, dest, paths, force)
    source_md = dest / "SOURCE.md"
    if downloaded or force or not source_md.is_file():
        date = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
        dest.mkdir(parents=True, exist_ok=True)
        source_md.write_text(_NOTE.format(repo=repo, commit=commit, date=date), encoding="utf-8")
    return {
        "destination": str(dest),
        "downloaded": downloaded,
        "skipped": skipped,
        "failed_paths": failed,
    }
