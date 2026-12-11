"""Sender identity: `--identity bind` from per-device source IPs, and `doctor --identity`.

Bind tests use 127.0.0.2 and 127.0.0.3: all of 127.0.0.0/8 is local on Windows and Linux, so
a listener on 127.0.0.1 sees the peer address of each device without any network setup.
"""

from __future__ import annotations

import json
import shutil
import socket
import threading
import time
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.output.identity import is_local_address, missing_local, setup_hints
from synthlog.output.syslog import SyslogSink, parse_syslog_uri

# Most Linux and Windows hosts answer on all of 127.0.0.0/8; macOS answers only on 127.0.0.1
# until aliases are added (`sudo ifconfig lo0 alias 127.0.0.2 up`, the same for .3).
LOOPBACK_ALIASES = is_local_address("127.0.0.2") and is_local_address("127.0.0.3")
needs_loopback_aliases = pytest.mark.skipif(
    not LOOPBACK_ALIASES, reason="loopback aliases 127.0.0.2 and 127.0.0.3 are not configured"
)

ROOT = Path(__file__).parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "profiles"
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
START = "2026-11-30T07:00:00Z"
IPS = "fortinet.fortigate.utm_ips"
THREAT = "panw.panos.threat"
NOT_LOCAL = "192.0.2.77"  # documentation range: never an address of the test machine
runner = CliRunner()

STREAM = {
    "id": "two",
    "sources": [
        {"profile": IPS, "device": "fgt-a", "source_ip": "127.0.0.2", "weight": 1},
        {"profile": THREAT, "device": "pa-a", "source_ip": "127.0.0.3", "weight": 1},
    ],
}


class UdpListener:
    """Records (payload, peer address) of every datagram."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.seen: list[tuple[bytes, str]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self.sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                return
            self.seen.append((data, peer[0]))

    def wait_for(self, count: int, seconds: float = 5.0) -> list[tuple[bytes, str]]:
        deadline = time.monotonic() + seconds
        while len(self.seen) < count and time.monotonic() < deadline:
            time.sleep(0.01)
        self._stop.set()
        self._thread.join(timeout=5)
        self.sock.close()
        return self.seen


class TcpListener:
    """Accepts any number of connections and records (payload, peer address) of each."""

    def __init__(self) -> None:
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(5)
        self.server.settimeout(0.1)
        self.port = self.server.getsockname()[1]
        self.connections: list[tuple[bytes, str]] = []
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._acceptor = threading.Thread(target=self._accept, daemon=True)
        self._acceptor.start()

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                conn, peer = self.server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            thread = threading.Thread(target=self._read, args=(conn, peer[0]), daemon=True)
            thread.start()
            self._threads.append(thread)

    def _read(self, conn: socket.socket, peer: str) -> None:
        data = b""
        while chunk := conn.recv(65536):
            data += chunk
        conn.close()
        self.connections.append((data, peer))

    def stop(self) -> list[tuple[bytes, str]]:
        time.sleep(0.1)
        self._stop.set()
        self._acceptor.join(timeout=5)
        for thread in self._threads:
            thread.join(timeout=10)  # ends when the sink closes its connection
        self.server.close()
        return self.connections


@pytest.fixture
def library(tmp_path, synthlog_home) -> Path:
    lib = tmp_path / "lib"
    for rel in ("fortinet/fortigate/utm_ips", "panw/panos/threat"):
        target = lib / f"{rel}.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(FIXTURES / f"{rel}.yaml", target)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


@pytest.fixture
def workspace(library, tmp_path) -> Path:
    folder = tmp_path / "ws"
    shutil.copytree(EXAMPLE, folder)
    (folder / "streams" / "dc-firewalls.yaml").unlink()
    write_stream(folder, "two", STREAM)
    return folder


def write_stream(workspace: Path, name: str, data: dict) -> Path:
    path = workspace / "streams" / f"{name}.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def write_env(workspace: Path, devices: list[dict], name: str = "env.yaml") -> Path:
    # a fuller environment than the reader needs: every other key must be ignored
    data = {
        "id": "labenv",
        "org": {"name": "ExampleCorp"},
        "segments": [{"name": "dmz", "cidr": "10.10.50.0/24"}],
        "devices": devices,
    }
    path = workspace / "environments" / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def fire(workspace: Path, *args: str):
    return runner.invoke(
        app, ["-w", str(workspace), "fire", "--allow-draft", "--start", START, *args]
    )


def doctor(workspace: Path, *args: str):
    return runner.invoke(app, ["-w", str(workspace), "doctor", "--json", *args])


def run_dirs(workspace: Path) -> list[Path]:
    runs = workspace / "runs"
    return sorted(runs.iterdir()) if runs.is_dir() else []


def run_record(result) -> dict:
    data = json.loads(result.stdout)["data"]
    return json.loads((Path(data["run_dir"]) / "run.json").read_text(encoding="utf-8"))


# --- local address detection and hints -------------------------------------------------------


@needs_loopback_aliases
def test_loopback_aliases_are_local_and_documentation_addresses_are_not():
    assert is_local_address("127.0.0.1")
    assert is_local_address("127.0.0.2")
    assert is_local_address("127.0.0.3")
    assert not is_local_address(NOT_LOCAL)
    assert not is_local_address("0.0.0.0")
    assert not is_local_address("not-an-ip")
    assert missing_local(["127.0.0.2", NOT_LOCAL, NOT_LOCAL]) == [NOT_LOCAL]


def test_setup_hints_are_text_per_os():
    windows = setup_hints(["10.0.0.11"], platform="win32")
    assert any("New-NetIPAddress" in line and "10.0.0.11" in line for line in windows)
    assert any("netsh" in line for line in windows)
    linux = setup_hints(["10.0.0.11", "10.0.0.11"], platform="linux")
    assert linux == ["sudo ip addr add 10.0.0.11/<prefix> dev <nic>"]
    macos = setup_hints(["127.0.0.2", "fd00::2"], platform="darwin")
    assert macos == [
        "sudo ifconfig <nic> inet 127.0.0.2 alias",
        "sudo ifconfig <nic> inet6 fd00::2 alias",
    ]


# --- the syslog sink, bound per device -------------------------------------------------------


@needs_loopback_aliases
def test_udp_sink_sends_each_device_from_its_own_address():
    listener = UdpListener()
    sink = SyslogSink(parse_syslog_uri(f"syslog://127.0.0.1:{listener.port}?proto=udp"))
    sink.configure({}, {"dev-a": "127.0.0.2", "dev-b": "127.0.0.3"})
    sink.write("dev-a", "from a")
    sink.write("dev-b", "from b")
    sink.write("dev-c", "from the default address")
    sink.close()
    seen = listener.wait_for(3)
    by_payload = {data.decode(): peer for data, peer in seen}
    assert by_payload == {
        "from a": "127.0.0.2",
        "from b": "127.0.0.3",
        "from the default address": "127.0.0.1",
    }


@needs_loopback_aliases
def test_tcp_sink_opens_one_connection_per_device_bound_to_its_address():
    listener = TcpListener()
    sink = SyslogSink(parse_syslog_uri(f"syslog://127.0.0.1:{listener.port}?proto=tcp"))
    sink.configure({}, {"dev-a": "127.0.0.2", "dev-b": "127.0.0.3"})
    for i in range(3):
        sink.write("dev-a", f"a{i}")
        sink.write("dev-b", f"b{i}")
    sink.close()
    seen = {peer: data for data, peer in listener.stop()}
    assert seen == {"127.0.0.2": b"a0\na1\na2\n", "127.0.0.3": b"b0\nb1\nb2\n"}


def test_bind_to_an_address_that_is_not_local_is_a_send_error():
    from synthlog.errors import SendError

    listener = UdpListener()
    sink = SyslogSink(parse_syslog_uri(f"syslog://127.0.0.1:{listener.port}?proto=udp"))
    sink.configure({}, {"dev-a": NOT_LOCAL})
    with pytest.raises(SendError, match=NOT_LOCAL):
        sink.write("dev-a", "x")
    listener.wait_for(0)


# --- fire --identity bind -------------------------------------------------------------------


@needs_loopback_aliases
def test_stream_fire_bind_shows_each_device_at_its_own_address(workspace):
    listener = UdpListener()
    result = fire(
        workspace,
        "--stream",
        "two",
        "--count",
        "40",
        "--identity",
        "bind",
        "--out",
        f"syslog://127.0.0.1:{listener.port}?proto=udp",
        "--json",
    )
    seen = listener.wait_for(40)
    assert result.exit_code == 0, result.stdout
    assert len(seen) == 40
    assert {peer for _, peer in seen} == {"127.0.0.2", "127.0.0.3"}
    # each device sends its own product's lines
    fgt = [data for data, peer in seen if peer == "127.0.0.2"]
    pan = [data for data, peer in seen if peer == "127.0.0.3"]
    assert fgt and pan
    assert all(b"devname=" in data for data in fgt)
    assert not any(b"devname=" in data for data in pan)
    record = run_record(result)
    assert record["identity"] == {
        "mode": "bind",
        "applied": True,
        "devices": [
            {"id": "fgt-a", "source_ip": "127.0.0.2"},
            {"id": "pa-a", "source_ip": "127.0.0.3"},
        ],
    }
    assert {d["id"]: d["source_ip"] for d in record["devices"]} == {
        "fgt-a": "127.0.0.2",
        "pa-a": "127.0.0.3",
    }
    assert json.loads(result.stdout)["data"]["identity"] == "bind"


@needs_loopback_aliases
def test_stream_fire_bind_over_tcp(workspace):
    listener = TcpListener()
    result = fire(
        workspace,
        "--stream",
        "two",
        "--count",
        "30",
        "--identity",
        "bind",
        "--out",
        f"syslog://127.0.0.1:{listener.port}?proto=tcp",
        "--json",
    )
    seen = listener.stop()
    assert result.exit_code == 0, result.stdout
    assert sorted(peer for _, peer in seen) == ["127.0.0.2", "127.0.0.3"]
    assert sum(data.count(b"\n") for data, _ in seen) == 30


def test_default_identity_sends_everything_from_this_machine(workspace):
    listener = UdpListener()
    result = fire(
        workspace,
        "--stream",
        "two",
        "--count",
        "10",
        "--out",
        f"syslog://127.0.0.1:{listener.port}?proto=udp",
        "--json",
    )
    seen = listener.wait_for(10)
    assert result.exit_code == 0
    assert {peer for _, peer in seen} == {"127.0.0.1"}
    assert run_record(result)["identity"] == {"mode": "default"}


@needs_loopback_aliases
def test_single_profile_bind_uses_the_environment_file(workspace):
    write_env(
        workspace,
        [
            {"name": "fgt-lab-01", "source_ip": "127.0.0.2", "inline": True},
            {"id": "other", "source_ip": "127.0.0.9"},
        ],
    )
    listener = UdpListener()
    result = fire(
        workspace,
        IPS,
        "--count",
        "5",
        "--identity",
        "bind",
        "--env",
        "environments/env.yaml",
        "--out",
        f"syslog://127.0.0.1:{listener.port}?proto=udp",
        "--json",
    )
    seen = listener.wait_for(5)
    assert result.exit_code == 0, result.stdout
    assert {peer for _, peer in seen} == {"127.0.0.2"}
    record = run_record(result)
    assert record["devices"][0]["source_ip"] == "127.0.0.2"
    assert record["identity"]["devices"] == [{"id": "fgt-lab-01", "source_ip": "127.0.0.2"}]


def test_stream_source_ip_wins_over_the_environment_file(workspace):
    write_env(workspace, [{"id": "fgt-a", "source_ip": "127.0.0.8"}])
    result = fire(
        workspace,
        "--stream",
        "two",
        "--env",
        "environments/env.yaml",
        "--count",
        "2",
        "--dry-run",
        "--json",
    )
    assert result.exit_code == 0, result.stdout
    devices = {
        d["id"]: d["source_ip"] for d in json.loads(result.stdout)["data"]["plan"]["devices"]
    }
    assert devices == {"fgt-a": "127.0.0.2", "pa-a": "127.0.0.3"}


def test_environment_file_replaces_the_lab_address_of_a_stream_device(workspace):
    data = {"id": "two", "sources": [{"profile": IPS, "device": "fgt-a"}]}
    write_stream(workspace, "two", data)
    write_env(workspace, [{"id": "FGT-A", "source_ip": "127.0.0.8"}])
    result = fire(
        workspace,
        *("--stream", "two", "--env", "environments/env.yaml", "--count", "2", "--dry-run"),
        "--json",
    )
    devices = json.loads(result.stdout)["data"]["plan"]["devices"]
    assert [d["source_ip"] for d in devices] == ["127.0.0.8"]


def test_missing_source_address_exits_2_and_sends_nothing(workspace):
    data = {"id": "two", "sources": [{"profile": IPS, "device": "fgt-a", "source_ip": NOT_LOCAL}]}
    write_stream(workspace, "two", data)
    listener = UdpListener()
    result = fire(
        workspace,
        "--stream",
        "two",
        "--count",
        "5",
        "--identity",
        "bind",
        "--out",
        f"syslog://127.0.0.1:{listener.port}?proto=udp",
        "--json",
    )
    seen = listener.wait_for(0, seconds=0.2)
    assert result.exit_code == 2
    assert seen == []
    assert run_dirs(workspace) == []
    message = json.loads(result.stdout)["error"]["message"]
    assert NOT_LOCAL in message and "fgt-a" in message and "doctor --identity" in message


def test_single_profile_with_lab_addresses_cannot_bind(workspace):
    result = fire(
        workspace,
        IPS,
        "--count",
        "1",
        "--identity",
        "bind",
        "--out",
        "syslog://127.0.0.1:9?proto=udp",
        "--json",
    )
    assert result.exit_code == 2
    assert "192.0.2." in json.loads(result.stdout)["error"]["message"]


def test_bind_with_a_file_sink_warns_and_still_runs(workspace, tmp_path):
    result = fire(
        workspace,
        "--stream",
        "two",
        "--count",
        "6",
        "--identity",
        "bind",
        "--out",
        f"file:{(tmp_path / 'out').as_posix()}",
        "--json",
    )
    assert result.exit_code == 0, result.stdout
    data = json.loads(result.stdout)["data"]
    assert len(data["warnings"]) == 1 and "no effect" in data["warnings"][0]
    assert run_record(result)["identity"]["applied"] is False
    assert (tmp_path / "out" / "fgt-a.log").is_file()


def test_bind_text_output_warns_once_for_stdout(workspace):
    result = fire(workspace, "--stream", "two", "--count", "2", "--identity", "bind")
    assert result.exit_code == 0
    assert result.output.count("--identity bind has no effect") == 1


@needs_loopback_aliases
def test_dry_run_shows_the_identity_plan_without_sending(workspace):
    result = fire(
        workspace,
        "--stream",
        "two",
        "--identity",
        "bind",
        "--count",
        "4",
        "--out",
        "syslog://127.0.0.1:9?proto=udp",
        "--dry-run",
    )
    assert result.exit_code == 0, result.output
    assert "identity: bind" in result.output
    assert "fgt-a (fgt-a) sends from 127.0.0.2 (local)" in result.output
    assert run_dirs(workspace) == []
    missing = {
        "id": "two",
        "sources": [{"profile": IPS, "device": "fgt-a", "source_ip": NOT_LOCAL}],
    }
    write_stream(workspace, "two", missing)
    result = fire(
        workspace, "--stream", "two", "--identity", "bind", "--count", "4",
        "--out", "syslog://127.0.0.1:9?proto=udp", "--dry-run",
    )  # fmt: skip
    assert result.exit_code == 0
    assert f"sends from {NOT_LOCAL} (NOT local)" in result.output


def test_unknown_identity_mode_is_rejected(workspace):
    result = fire(workspace, "--stream", "two", "--count", "1", "--identity", "spoof")
    assert result.exit_code == 2
    assert "default or bind" in result.output


def test_stream_source_ip_must_be_an_ip_address(workspace):
    bad = {"id": "two", "sources": [{"profile": IPS, "source_ip": "fgt.example.com"}]}
    write_stream(workspace, "two", bad)
    result = fire(workspace, "--stream", "two", "--count", "1", "--json")
    assert result.exit_code == 1
    assert "not an IP address" in json.loads(result.output)["error"]["message"]


def test_sources_of_one_device_must_agree_on_the_source_ip(workspace):
    bad = {
        "id": "two",
        "sources": [
            {"profile": IPS, "device": "fgt-a", "source_ip": "127.0.0.2"},
            {"profile": THREAT, "device": "fgt-a", "source_ip": "127.0.0.3"},
        ],
    }
    write_stream(workspace, "two", bad)
    result = fire(workspace, "--stream", "two", "--count", "1", "--json")
    assert result.exit_code == 2
    assert "two source_ip values" in json.loads(result.output)["error"]["message"]


# --- replay --identity bind -----------------------------------------------------------------


@needs_loopback_aliases
def test_replay_bind_sends_from_the_profile_device_address(workspace, tmp_path):
    source = tmp_path / "in.log"
    source.write_text("line one\nline two\nline three\n", encoding="utf-8")
    write_env(workspace, [{"id": "fgt-lab-01", "source_ip": "127.0.0.3"}])
    listener = UdpListener()
    result = runner.invoke(
        app,
        [
            "-w", str(workspace), "replay", str(source), "--profile", IPS, "--allow-draft",
            "--retime", "off", "--identity", "bind", "--env", "environments/env.yaml",
            "--out", f"syslog://127.0.0.1:{listener.port}?proto=udp", "--json",
        ],
    )  # fmt: skip
    seen = listener.wait_for(3)
    assert result.exit_code == 0, result.stdout
    assert {peer for _, peer in seen} == {"127.0.0.3"}
    record = run_record(result)
    assert record["identity"]["devices"] == [{"id": "fgt-lab-01", "source_ip": "127.0.0.3"}]
    assert record["devices"][0]["source_ip"] == "127.0.0.3"


def test_replay_bind_needs_a_profile(workspace, tmp_path):
    source = tmp_path / "in.log"
    source.write_text("line\n", encoding="utf-8")
    result = runner.invoke(
        app, ["-w", str(workspace), "replay", str(source), "--identity", "bind", "--json"]
    )
    assert result.exit_code == 2
    assert "needs --profile" in json.loads(result.output)["error"]["message"]


# --- doctor --identity ----------------------------------------------------------------------


@needs_loopback_aliases
def test_doctor_identity_reports_missing_aliases_with_exit_1(workspace):
    write_env(
        workspace,
        [
            {"id": "fgt-dc-01", "hostname": "FGT-DC-01", "source_ip": "127.0.0.2"},
            {"id": "pa-dc", "hostname": "PA-DC", "source_ip": NOT_LOCAL},
            {"id": "no-ip"},
        ],
    )
    result = doctor(workspace, "--identity", "--env", "environments/env.yaml")
    assert result.exit_code == 1, result.stdout
    envelope = json.loads(result.stdout)
    assert envelope["error"]["type"] == "ValidationFailed"
    data = envelope["data"]
    rows = {r["id"]: (r["source_ip"], r["local"]) for r in data["identity"]}
    assert rows == {"fgt-dc-01": ("127.0.0.2", True), "pa-dc": (NOT_LOCAL, False)}
    assert data["passed"] is False
    assert any(NOT_LOCAL in hint for hint in data["hints"])
    assert not any("127.0.0.2" in hint for hint in data["hints"])


def test_doctor_identity_text_lists_devices_and_hints(workspace):
    write_env(workspace, [{"id": "pa-dc", "hostname": "PA-DC", "source_ip": NOT_LOCAL}])
    result = runner.invoke(
        app, ["-w", str(workspace), "doctor", "--identity", "--env", "environments/env.yaml"]
    )
    assert result.exit_code == 1
    assert f"pa-dc (PA-DC): {NOT_LOCAL} MISSING" in result.output
    assert "not run" in result.output
    assert "<nic>" in result.output  # a placeholder: synthlog does not know the adapter


@needs_loopback_aliases
def test_doctor_identity_passes_when_all_addresses_are_local(workspace):
    write_env(
        workspace,
        [{"id": "a", "source_ip": "127.0.0.2"}, {"id": "b", "source_ip": "127.0.0.3"}],
    )
    result = doctor(workspace, "--identity", "--env", "environments/env.yaml")
    assert result.exit_code == 0, result.stdout
    data = json.loads(result.stdout)["data"]
    assert data["passed"] is True and data["hints"] == []
    assert all(r["local"] for r in data["identity"])


@needs_loopback_aliases
def test_doctor_identity_checks_a_stream(workspace):
    result = doctor(workspace, "--identity", "--stream", "two")
    assert result.exit_code == 0, result.stdout
    rows = {r["id"]: r["source_ip"] for r in json.loads(result.stdout)["data"]["identity"]}
    assert rows == {"fgt-a": "127.0.0.2", "pa-a": "127.0.0.3"}


def test_doctor_identity_for_a_stream_with_lab_addresses_is_missing(workspace):
    write_stream(workspace, "lab", {"id": "lab", "sources": [{"profile": IPS}]})
    result = doctor(workspace, "--identity", "--stream", "lab")
    assert result.exit_code == 1
    rows = json.loads(result.stdout)["data"]["identity"]
    assert rows[0]["source_ip"].startswith("192.0.2.") and rows[0]["local"] is False


def test_doctor_identity_needs_env_or_stream(workspace):
    result = doctor(workspace, "--identity")
    assert result.exit_code == 2
    assert "--env" in json.loads(result.stdout)["error"]["message"]
    result = doctor(workspace, "--env", "environments/env.yaml")
    assert result.exit_code == 2
