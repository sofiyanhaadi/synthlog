"""System-level services."""

from __future__ import annotations

import platform

from synthlog import __version__
from synthlog.models.common import VersionInfo


def get_version() -> VersionInfo:
    return VersionInfo(version=__version__, python=platform.python_version())
