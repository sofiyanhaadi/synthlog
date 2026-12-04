"""No test may reach beyond loopback, and `--dry-run` must not touch the network at all."""

from __future__ import annotations

import json
import shutil
import socket
from pathlib import Path

import pytest
from typer.testing import CliRunner

from synthlog.cli.main import app

FIXTURE = (
    Path(__file__).parents[1] / "fixtures" / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
)
PID = "fortinet.fortigate.utm_ips"
START = "2026-11-30T07:00:00Z"
runner = CliRunner()


@pytest.fixture
def library(tmp_path, synthlog_home) -> Path:
    lib = tmp_path / "lib"
    target = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    shutil.copy(FIXTURE, target)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


@pytest.fixture
def no_sockets(monkeypatch):
    """Fail on any socket creation, connection, send or name lookup."""

    def boom(*args, **kwargs):
        raise AssertionError("a socket was used")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket, "gethostbyname", boom)


def dry(*args: str):
    return runner.invoke(app, ["fire", PID, "--start", START, "--dry-run", *args])


def runs_exist(synthlog_home: Path) -> bool:
    return any(synthlog_home.rglob("runs")) or any(Path.cwd().rglob("run.json"))


def test_loopback_guard_blocks_external_addresses():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        with pytest.raises(AssertionError, match="non-loopback"):
            sock.sendto(b"x", ("192.0.2.1", 514))
        with pytest.raises(AssertionError, match="non-loopback"):
            sock.connect(("192.0.2.1", 514))
        with pytest.raises(AssertionError, match="non-loopback"):
            socket.getaddrinfo("example.com", 80)
    finally:
        sock.close()


def test_dry_run_opens_no_socket_and_makes_no_run_folder(library, synthlog_home, no_sockets):
    for out in ("-", "syslog://203.0.113.9:514?proto=tcp", "syslog://203.0.113.9:514"):
        result = dry("--count", "5", "--out", out)
        assert result.exit_code == 0, result.stderr
    assert not list(synthlog_home.rglob("run.json"))
    assert not list(synthlog_home.rglob("fire-*"))


def test_dry_run_samples_equal_head_of_real_run(library):
    real = runner.invoke(app, ["fire", PID, "--start", START, "--count", "10", "--seed", "9"])
    dry_json = dry("--count", "10", "--seed", "9", "--json")
    assert dry_json.exit_code == 0, dry_json.stderr
    samples = json.loads(dry_json.stdout)["data"]["samples"]
    assert samples == real.stdout.splitlines()[:3]


def test_dry_run_plan_shape_and_sample_limits(library):
    data = json.loads(dry("--count", "2", "--seed", "4", "--out", "-", "--json").stdout)["data"]
    plan = data["plan"]
    assert len(data["samples"]) == 2  # fewer than 3 when count is smaller
    assert plan["target"] == "-" and plan["target_name"] is None
    assert plan["profile"]["id"] == PID and plan["profile"]["status"] == "approved"
    assert plan["profile"]["vendor"] == "Fortinet" and plan["profile"]["log_type"] == "utm/ips"
    assert plan["devices"][0]["hostname"] == "FGT-LAB-01"
    assert plan["devices"][0]["source_ip"].startswith("192.0.2.")
    assert (plan["count"], plan["seed"], plan["interval"]) == (2, 4, 1.0)
    assert plan["start"].startswith("2026-11-30T07:00:00")
    assert (
        len(json.loads(dry("--count", "9", "--samples", "5", "--json").stdout)["data"]["samples"])
        == 5
    )


def test_dry_run_text_output(library):
    result = dry("--count", "9")
    assert result.exit_code == 0
    assert "dry run" in result.stdout and "target: -" in result.stdout
    assert "FGT-LAB-01" in result.stdout and "samples (3):" in result.stdout


def test_dry_run_still_validates(library):
    assert dry("--count", "1", "--out", "tcp://x").exit_code == 2
    assert dry("--count", "1", "--out", "syslog://h:99999").exit_code == 2
    assert dry("--count", "1", "--out", "@missing").exit_code == 2
    assert dry("--count", "1", "--representation", "nope").exit_code == 2
    assert dry("--count", "0").exit_code == 2
