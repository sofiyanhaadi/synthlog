"""Version information of a program, as Sysmon event 1 reports it (OriginalFileName and so on).

Windows programs are looked up by their full path in `data/windows_files.json`. By path and not
by name, so that a program that only calls itself `svchost.exe` gets no Microsoft details. Any
other program has none (Sysmon writes `-`), unless the scenario states them.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any

FILES = Path(__file__).resolve().parents[1] / "data" / "windows_files.json"
KEYS = ("original_file_name", "description", "product", "company", "file_version")


@lru_cache(maxsize=1)
def _known() -> dict[str, dict[str, Any]]:
    files: dict[str, dict[str, Any]] = json.loads(FILES.read_text(encoding="utf-8"))["files"]
    return files


def process_info(image: str, given: Mapping[str, Any] | None = None) -> dict[str, str]:
    """`file.*` attributes for the program at `image`; `given` values replace the known ones."""
    path = image.lower().replace("/", "\\").replace("\\syswow64\\", "\\system32\\")
    known = _known().get(path, {})
    given = given or {}
    return {f"file.{key}": given.get(key) or known.get(key) or "-" for key in KEYS}
