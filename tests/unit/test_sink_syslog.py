"""Syslog sink against real loopback listeners, plus named targets and URI validation."""

from __future__ import annotations

import json
import shutil
import socket
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.output.syslog import parse_syslog_uri
from synthlog.pipeline.fire import render_lines
from synthlog.profiles import loader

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


class UdpListener:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.datagrams: list[bytes] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.datagrams.append(self.sock.recvfrom(65535)[0])
            except TimeoutError:
                continue
            except OSError:
                return

    def stop(self) -> list[bytes]:
        # Datagrams sent before this call are already queued; let the thread drain them.
        self._stop.set()
        self._thread.join(timeout=5)
        try:
            self.sock.settimeout(0)
            while True:
                self.datagrams.append(self.sock.recvfrom(65535)[0])
        except OSError:
            pass
        self.sock.close()
        return self.datagrams


class TcpListener:
    def __init__(self) -> None:
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]
        self.data = b""
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        conn, _ = self.server.accept()
        with conn:
            while chunk := conn.recv(65536):
                self.data += chunk

    def stop(self) -> bytes:
        self._thread.join(timeout=10)  # ends when the sink closes the connection
        self.server.close()
        return self.data


def fire(*args: str):
    return runner.invoke(app, ["fire", PID, "--start", START, *args])


def expected_lines(count: int, seed: int = 1) -> list[str]:
    profile = loader.get(PID, _library()).profile
    start = datetime(2026, 11, 30, 7, 0, tzinfo=UTC)
    return render_lines(profile, seed=seed, start=start, interval=1.0, count=count)


def _library() -> Path:
    import os

    cfg = yaml.safe_load((Path(os.environ["SYNTHLOG_HOME"]) / "config.yaml").read_text())
    return Path(cfg["library"])


def run_record(envelope: dict) -> dict:
    return json.loads((Path(envelope["data"]["run_dir"]) / "run.json").read_text(encoding="utf-8"))


def test_udp_listener_receives_exactly_what_run_json_says(library):
    listener = UdpListener()
    result = fire(
        "--count",
        "50",
        "--seed",
        "3",
        "--out",
        f"syslog://127.0.0.1:{listener.port}?proto=udp",
        "--json",
    )
    received = listener.stop()
    assert result.exit_code == 0, result.stdout
    envelope = json.loads(result.stdout)
    record = run_record(envelope)
    assert record["counts"]["total"] == len(received) == 50
    assert [d.decode("utf-8") for d in received] == expected_lines(50, seed=3)
    assert record["sink"] == {
        "type": "syslog",
        "target": f"syslog://127.0.0.1:{listener.port}?proto=udp",
    }
    assert envelope["data"]["sink"] == record["sink"]["target"]
    assert record["errors"] == []


def test_default_proto_is_udp(library):
    listener = UdpListener()
    result = fire("--count", "2", "--out", f"syslog://127.0.0.1:{listener.port}")
    assert result.exit_code == 0, result.stderr
    assert len(listener.stop()) == 2


def test_tcp_lf_framing(library):
    listener = TcpListener()
    result = fire(
        "--count",
        "40",
        "--seed",
        "5",
        "--out",
        f"syslog://127.0.0.1:{listener.port}?proto=tcp",
        "--json",
    )
    data = listener.stop()
    assert result.exit_code == 0, result.stdout
    assert data.endswith(b"\n")
    lines = data.decode("utf-8").split("\n")[:-1]
    assert lines == expected_lines(40, seed=5)
    assert run_record(json.loads(result.stdout))["counts"]["total"] == len(lines)


def test_tcp_octet_framing(library):
    listener = TcpListener()
    result = fire(
        "--count",
        "30",
        "--seed",
        "5",
        "--out",
        f"syslog://127.0.0.1:{listener.port}?proto=tcp&framing=octet",
        "--json",
    )
    data = listener.stop()
    assert result.exit_code == 0, result.stdout
    messages, pos = [], 0
    while pos < len(data):
        space = data.index(b" ", pos)
        length = int(data[pos:space])
        messages.append(data[space + 1 : space + 1 + length].decode("utf-8"))
        pos = space + 1 + length
    assert pos == len(data)
    assert messages == expected_lines(30, seed=5)
    record = run_record(json.loads(result.stdout))
    assert record["counts"]["total"] == 30
    assert record["sink"]["target"].endswith("?proto=tcp&framing=octet")


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_tcp_connect_failure_exits_3_and_records_error(library, synthlog_home):
    port = _closed_port()
    result = fire("--count", "5", "--out", f"syslog://127.0.0.1:{port}?proto=tcp", "--json")
    assert result.exit_code == 3
    envelope = json.loads(result.stdout or result.stderr)
    assert envelope["error"]["type"] == "SendError"
    assert envelope["data"]["events"] == 0
    run_json = next(synthlog_home.rglob("run.json"))
    record = json.loads(run_json.read_text(encoding="utf-8"))
    assert record["counts"]["total"] == 0
    assert record["errors"][0]["type"] == "SendError"
    assert str(port) in record["errors"][0]["message"]


def test_tcp_failure_midway_records_partial_count(library, synthlog_home):
    # A server that reads one byte and then resets the connection.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve() -> None:
        conn, _ = srv.accept()
        conn.recv(1)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
        conn.close()  # RST
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    result = fire(
        "--count", "200000", "--interval", "0", "--out", f"syslog://127.0.0.1:{port}?proto=tcp"
    )
    t.join(timeout=5)
    assert result.exit_code == 3
    record = json.loads(next(synthlog_home.rglob("run.json")).read_text(encoding="utf-8"))
    assert 0 < record["counts"]["total"] < 200000
    assert record["errors"]


@pytest.mark.parametrize(
    "uri",
    [
        "syslog://",
        "syslog://127.0.0.1:0",
        "syslog://127.0.0.1:70000",
        "syslog://127.0.0.1:abc",
        "syslog://127.0.0.1:514?proto=sctp",
        "syslog://127.0.0.1:514?proto=udp&framing=octet",
        "syslog://127.0.0.1:514?proto=tcp&framing=crlf",
        "syslog://127.0.0.1:514?proto=tcp&bogus=1",
        "syslog://127.0.0.1:514?proto=tcp&proto=udp",
        "syslog://127.0.0.1:514/path",
        "syslog://user@127.0.0.1:514",
    ],
)
def test_bad_uris_exit_2(library, uri):
    result = fire("--count", "1", "--out", uri)
    assert result.exit_code == 2
    assert "syslog" in result.stderr


def test_parse_defaults_and_normalization():
    t = parse_syslog_uri("syslog://10.0.0.5")
    assert (t.host, t.port, t.proto, t.framing) == ("10.0.0.5", 514, "udp", "lf")
    assert t.uri == "syslog://10.0.0.5:514?proto=udp"
    assert parse_syslog_uri("syslog://[::1]:600?proto=tcp").uri == (
        "syslog://[::1]:600?proto=tcp&framing=lf"
    )


def _set_targets(workspace: Path, targets: dict[str, str]) -> None:
    path = workspace / "synthlog.yaml"
    cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
    cfg["targets"] = targets
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")


def _workspace(library) -> Path:
    result = fire("--count", "1")  # creates the default workspace
    assert result.exit_code == 0, result.stderr
    return Path(
        json.loads(runner.invoke(app, ["workspace", "current", "--json"]).stdout)["data"]["path"]
    )


def test_named_target_resolves_and_is_recorded(library):
    ws = _workspace(library)
    listener = UdpListener()
    _set_targets(ws, {"lab": f"syslog://127.0.0.1:{listener.port}?proto=udp"})
    result = fire("--count", "4", "--out", "@lab", "--json")
    received = listener.stop()
    assert result.exit_code == 0, result.stdout
    assert len(received) == 4
    envelope = json.loads(result.stdout)
    record = run_record(envelope)
    assert record["sink"] == {
        "type": "syslog",
        "target": f"syslog://127.0.0.1:{listener.port}?proto=udp",
        "name": "lab",
    }
    assert envelope["data"]["target_name"] == "lab"


def test_unknown_named_target_exits_2_and_lists_names(library):
    ws = _workspace(library)
    _set_targets(ws, {"lab": "syslog://127.0.0.1:1", "other": "-"})
    result = fire("--count", "1", "--out", "@nope")
    assert result.exit_code == 2
    assert "@nope" in result.stderr and "lab, other" in result.stderr
