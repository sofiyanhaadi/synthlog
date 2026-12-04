"""Golden output of the fixture profile.

Regenerate after an intended change to rendering or to the fixture profile:

    SYNTHLOG_UPDATE_GOLDEN=1 pytest tests/golden

then review the diff of the .log file before committing it.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from typer.testing import CliRunner

from synthlog.cli.main import app

FIXTURE = (
    Path(__file__).parents[1] / "fixtures" / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
)
GOLDEN = Path(__file__).parent / "fortinet.fortigate.utm_ips.seed7.log"


def test_fortigate_utm_ips_seed7(tmp_path, synthlog_home):
    lib = tmp_path / "lib"
    target = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    shutil.copy(FIXTURE, target)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")

    result = CliRunner().invoke(
        app,
        ["fire", "fortinet.fortigate.utm_ips", "--count", "50", "--seed", "7"]
        + ["--start", "2026-11-30T07:00:00Z"],
    )
    assert result.exit_code == 0, result.stderr
    if os.environ.get("SYNTHLOG_UPDATE_GOLDEN") == "1":
        GOLDEN.write_bytes(result.stdout_bytes)
    assert result.stdout_bytes == GOLDEN.read_bytes()
