"""Sample services: fetch the pinned Elastic corpus and resolve sample refs."""

from __future__ import annotations

from collections.abc import Callable

import httpx

from synthlog.config import load_config
from synthlog.errors import SendError
from synthlog.models.samples import SampleRef, SamplesFetchResult
from synthlog.samples import fetch as fetcher
from synthlog.samples import refs
from synthlog.samples.manifest import SOURCE, load_manifest, select_packages


def fetch(
    only: list[str] | None = None,
    all_: bool = False,
    force: bool = False,
    client_factory: Callable[[], httpx.Client] | None = None,
) -> SamplesFetchResult:
    manifest = load_manifest()
    packages = select_packages(manifest, only, all_)
    samples_dir = load_config().samples
    raw = fetcher.fetch(manifest, packages, samples_dir, force, client_factory)
    result = SamplesFetchResult(
        source=SOURCE,
        commit=manifest["commit"],
        destination=raw["destination"],
        packages=packages,
        downloaded=raw["downloaded"],
        skipped=raw["skipped"],
        failed=len(raw["failed_paths"]),
        failed_paths=raw["failed_paths"],
    )
    if result.failed:
        raise SendError(
            f"{result.failed} file(s) failed to download, e.g. {result.failed_paths[0]}",
            data=result.model_dump(mode="json"),
        )
    return result


def resolve(ref: str) -> SampleRef:
    path = refs.resolve(ref, load_config().samples)
    return SampleRef(ref=ref, path=str(path))
