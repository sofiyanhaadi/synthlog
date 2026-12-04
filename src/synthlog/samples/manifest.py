"""Loading and querying the bundled manifest of Elastic integration pipeline samples."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from synthlog.errors import InputError

SOURCE = "elastic-integrations"
PILOT_PACKAGES = ("fortinet_fortigate", "panw", "checkpoint", "trend_micro_vision_one", "windows")
MANIFEST_PATH = Path(__file__).with_name("manifest.json")


def load_manifest() -> dict[str, Any]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def select_packages(manifest: dict[str, Any], only: list[str] | None, all_: bool) -> list[str]:
    """Package names to fetch: `only` (validated), every package, or the pilot set."""
    known = manifest["packages"]
    if only:
        unknown = [p for p in only if p not in known]
        if unknown:
            raise InputError(f"unknown package(s): {', '.join(unknown)}")
        return list(dict.fromkeys(only))
    if all_:
        return sorted(known)
    return [p for p in PILOT_PACKAGES if p in known]


def package_paths(manifest: dict[str, Any], package: str) -> list[str]:
    """Upstream sample file paths of one package."""
    return [
        f"{ds['dir']}/{name}"
        for ds in manifest["packages"][package].values()
        for name in ds["files"]
    ]


def license_paths(manifest: dict[str, Any]) -> list[str]:
    lic = manifest["license"]
    return [lic["root"], *lic["texts"], *lic["packages"]]
