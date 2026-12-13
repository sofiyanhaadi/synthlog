"""Wazuh agent sink and enrollment against fake managers on loopback.

`FakeManager` reads the messages with its own code, written from the protocol description, so a
mistake in `wazuh_protocol` does not cancel itself out. Only the AES routine is shared; it is
checked against the NIST vectors first.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import socket
import stat
import struct
import sys
import threading
import zlib
from pathlib import Path

import pytest
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import InputError, SendError
from synthlog.output import wazuh_enroll, wazuh_protocol
from synthlog.output.aes import Aes256Cbc
from synthlog.output.wazuh_agent import (
    WazuhAgentSink,
    event_payload,
    parse_wazuh_agent_uri,
)

FIXTURES = Path(__file__).parents[1] / "fixtures" / "profiles"
FGT = "fortinet.fortigate.utm_ips"
WIN = "microsoft.windows.security"
RAW_KEY = "0f" * 32
KEY_LINE = f"007 synthlog-lab any {RAW_KEY}"
START = "2026-11-30T07:00:00Z"
runner = CliRunner()


class FakeManager:
    """Accepts connections, decodes every message and acknowledges control messages."""

    def __init__(self, raw_key: str = RAW_KEY, mode: str = "normal") -> None:
        # mode: normal, silent (never answers), refuse (error reply), noisy (extra traffic)
        self.cipher = Aes256Cbc(
            hashlib.md5(raw_key.encode()).hexdigest().encode(), b"FEDCBA0987654321"
        )
        self.mode = mode
        self.ids: list[str] = []
        self.counters: list[tuple[int, int]] = []
        self.control: list[str] = []
        self.events: list[str] = []
        self.bad = 0
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            with conn:
                try:
                    self._session(conn)
                except OSError:
                    pass

    @staticmethod
    def _exact(conn: socket.socket, size: int) -> bytes:
        data = b""
        while len(data) < size:
            part = conn.recv(size - len(data))
            if not part:
                raise ConnectionError
            data += part
        return data

    def _session(self, conn: socket.socket) -> None:
        while True:
            size = int.from_bytes(self._exact(conn, 4), "little")
            data = self._exact(conn, size)
            match = re.match(rb"!(\d+)!#AES:", data)
            assert match, data[:20]
            self.ids.append(match[1].decode())
            try:
                clear = self.cipher.decrypt(data[match.end() :])
            except ValueError:
                self.bad += 1
                return  # like the manager: drop the connection
            assert len(clear) % 8 == 0 and clear[:1] == b"!"
            text = zlib.decompress(clear.lstrip(b"!"))
            assert hashlib.md5(text[32:]).hexdigest().encode() == text[:32]
            head = re.match(rb"(\d{5})(\d{10}):(\d{4}):", text[32:])
            assert head
            self.counters.append((int(head[2]), int(head[3])))
            message = text[32 + head.end() :]
            if message.startswith(b"#!-"):
                self.control.append(message.decode())
                if b"shutdown" not in message:
                    self._answer(conn)
            else:
                self.events.append(message.decode())

    def _answer(self, conn: socket.socket) -> None:
        if self.mode == "silent":
            return
        if self.mode == "refuse":
            self._say(conn, b'#!-err {"message":"Incompatible version"}')
            return
        if self.mode == "noisy":
            conn.sendall(struct.pack("<I", 9000) + b"#AES:" + b"z" * 8995)  # a shared file
            self._say(conn, b"#!-up file abc merged.mg")
        self._say(conn, b"#!-agent ack ")

    def _say(self, conn: socket.socket, payload: bytes) -> None:
        body = b"12345" + b"0000000001:0001:" + payload
        packed = zlib.compress(hashlib.md5(body).hexdigest().encode() + body)
        packed = b"!" * (8 - len(packed) % 8) + packed
        data = b"#AES:" + self.cipher.encrypt(packed)
        conn.sendall(len(data).to_bytes(4, "little") + data)

    def close(self) -> None:
        self.server.close()


@pytest.fixture
def manager():
    fake = FakeManager()
    yield fake
    fake.close()


@pytest.fixture
def library(tmp_path, synthlog_home, monkeypatch) -> Path:
    lib = tmp_path / "lib"
    for name in ("fortinet/fortigate/utm_ips.yaml", "microsoft/windows/security.yaml"):
        (lib / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(FIXTURES / name, lib / name)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    monkeypatch.setenv("WAZUH_AGENT_KEY", KEY_LINE)
    return lib


def sink_for(port: int, key: str = KEY_LINE) -> WazuhAgentSink:
    target = parse_wazuh_agent_uri(f"wazuh-agent://127.0.0.1:{port}")
    return WazuhAgentSink(target, environ={"WAZUH_AGENT_KEY": key})


def cli(*args: str):
    return runner.invoke(app, [*args])


# -- AES and messages ------------------------------------------------------------------------


def test_aes_matches_the_nist_cbc_vectors():
    # SP 800-38A, F.2.5 / F.2.6 (AES-256-CBC)
    cipher = Aes256Cbc(
        bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
        bytes(range(16)),
    )
    plain = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
    )
    sealed = cipher.encrypt(plain)
    assert sealed[:64].hex() == (
        "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
        "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"
    )
    assert len(sealed) == 80  # a full block of padding
    assert cipher.decrypt(sealed) == plain


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 1000])
def test_aes_round_trip(size):
    cipher = Aes256Cbc(b"k" * 32, b"i" * 16)
    assert cipher.decrypt(cipher.encrypt(b"x" * size)) == b"x" * size


def test_aes_rejects_bad_input():
    cipher = Aes256Cbc(b"k" * 32, b"i" * 16)
    for data in (b"", b"short", b"\0" * 16):
        with pytest.raises(ValueError):
            cipher.decrypt(data)


def test_local_counter_rolls_over_into_the_global_one():
    channel = wazuh_protocol.Channel(
        wazuh_protocol.parse_agent_key(KEY_LINE, "test"), first_global=5
    )
    channel._local = wazuh_protocol.LOCAL_MAX - 1
    channel.seal(b"a")
    assert (channel._global, channel._local) == (5, 9997)
    channel.seal(b"b")
    assert (channel._global, channel._local) == (6, 1)


def test_frames_are_taken_one_by_one():
    buffer = bytearray(wazuh_protocol.frame(b"one") + wazuh_protocol.frame(b"two")[:5])
    assert wazuh_protocol.take_frame(buffer) == b"one"
    assert wazuh_protocol.take_frame(buffer) is None
    buffer += b"wo"
    assert wazuh_protocol.take_frame(buffer) == b"two"
    with pytest.raises(wazuh_protocol.ProtocolError):
        wazuh_protocol.take_frame(bytearray(b"\xff\xff\xff\xff"))


# -- key and URI -----------------------------------------------------------------------------


def test_key_as_line_or_base64():
    for text in (KEY_LINE, KEY_LINE + "\n", base64.b64encode(KEY_LINE.encode()).decode()):
        key = wazuh_protocol.parse_agent_key(text, "x")
        assert (key.id, key.name, key.ip, key.key) == ("007", "synthlog-lab", "any", RAW_KEY)
        assert RAW_KEY not in repr(key)


@pytest.mark.parametrize("text", ["", "abc", RAW_KEY, KEY_LINE + "\n" + KEY_LINE, "007 x any"])
def test_bad_key_is_refused_without_quoting_it(text):
    with pytest.raises(InputError) as caught:
        wazuh_protocol.parse_agent_key(text, "environment variable X")
    assert "environment variable X" in caught.value.message
    assert RAW_KEY not in caught.value.message


def test_uri_defaults_and_options(tmp_path):
    assert parse_wazuh_agent_uri("wazuh-agent://lab").uri == (
        "wazuh-agent://lab:1514?key_env=WAZUH_AGENT_KEY"
    )
    assert parse_wazuh_agent_uri("wazuh-agent://lab:9?key_env=K2").uri == (
        "wazuh-agent://lab:9?key_env=K2"
    )
    path = (tmp_path / "k").as_posix()
    assert parse_wazuh_agent_uri(f"wazuh-agent://lab?key_file={path}").key_file == path


@pytest.mark.parametrize(
    "spec",
    [
        "wazuh-agent://",
        "wazuh-agent://lab:0",
        "wazuh-agent://lab:99999",
        "wazuh-agent://lab/path",
        "wazuh-agent://lab?key_file=relative.key",
        "wazuh-agent://lab?key_env=A&key_file=/x",
        "wazuh-agent://lab?key_env=A&key_env=B",
        f"wazuh-agent://lab?key={RAW_KEY}",
        f"wazuh-agent://lab?key_env=007+x+any+{RAW_KEY}",
        f"wazuh-agent://user:{RAW_KEY}@lab",
    ],
)
def test_bad_uri_is_refused_without_quoting_secrets(spec):
    with pytest.raises(InputError) as caught:
        parse_wazuh_agent_uri(spec)
    assert RAW_KEY not in caught.value.message


def test_key_file(tmp_path):
    path = tmp_path / "lab.key"
    path.write_text(KEY_LINE + "\n", encoding="utf-8")
    target = parse_wazuh_agent_uri(f"wazuh-agent://lab?key_file={path.as_posix()}")
    assert WazuhAgentSink(target).agent == {"id": "007", "name": "synthlog-lab"}
    path.unlink()
    with pytest.raises(InputError, match="cannot read the agent key file"):
        WazuhAgentSink(target)


# -- what is sent ----------------------------------------------------------------------------


def test_log_lines_lose_the_pri_and_name_the_device():
    assert event_payload("fgt:1 a", "<189>date=2026-11-30 x=1") == (
        b"1:synthlog-fgt_1_a:date=2026-11-30 x=1"
    )


def test_windows_xml_becomes_an_eventchannel_message():
    line = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4672</EventID>"
        "<Version>0</Version></System><EventData><Data Name='SubjectUserSid'>S-1-5-18</Data>"
        "</EventData></Event>"
    )
    head, body = event_payload("dc01", line).decode().split("{", 1)
    assert head == "f:EventChannel:"
    document = json.loads("{" + body)
    assert list(document) == ["Message", "Event"]
    assert document["Event"] == line
    assert document["Message"].startswith("Special privileges assigned to new logon.")
    assert "S-1-5-18" in document["Message"]


def test_windows_xml_that_cannot_be_parsed_is_sent_without_message():
    line = "<Event><System/><RenderingInfo/></Event>"
    document = json.loads(event_payload("dc01", line).decode().removeprefix("f:EventChannel:"))
    assert document == {"Message": "", "Event": line}


def test_too_long_line():
    with pytest.raises(SendError, match="too long"):
        event_payload("fgt", "x" * 70_000)


# -- the session -----------------------------------------------------------------------------


def test_session(manager):
    sink = sink_for(manager.port)
    for i in range(3):
        sink.write("fgt", f"<189>n={i}")
    sink.close()
    assert manager.events == [f"1:synthlog-fgt:n={i}" for i in range(3)]
    assert sink.sent == 3 and sink.confirmed and sink.closing_warnings() == []
    assert set(manager.ids) == {"007"}
    assert manager.counters == sorted(set(manager.counters))  # strictly rising
    assert json.loads(manager.control[0].removeprefix("#!-agent startup ")) == {"version": "v4.0.0"}
    assert all("synthlog" in c and c.count("\n") == 2 for c in manager.control[1:3])
    manager.thread.join(0.2)
    assert manager.control[-1] == "#!-agent shutdown "


def test_nothing_is_opened_without_a_write(manager):
    sink = sink_for(manager.port)
    sink.close()
    assert manager.ids == [] and sink.closing_warnings() == []


def test_other_messages_from_the_manager_are_ignored():
    fake = FakeManager(mode="noisy")
    try:
        sink = sink_for(fake.port)
        sink.write("fgt", "a=1")
        sink.close()
        assert sink.confirmed and fake.events == ["1:synthlog-fgt:a=1"]
    finally:
        fake.close()


def test_keepalive_is_repeated_in_a_long_run(manager):
    now = [0.0]
    target = parse_wazuh_agent_uri(f"wazuh-agent://127.0.0.1:{manager.port}")
    sink = WazuhAgentSink(target, environ={"WAZUH_AGENT_KEY": KEY_LINE}, clock=lambda: now[0])
    for _ in range(4):
        sink.write("fgt", "a=1")
        now[0] += 6.0
    sink.close()
    # startup, keepalive on connect, one at 12 s, one to confirm
    assert len([c for c in manager.control if "shutdown" not in c]) == 4
    assert sink.confirmed


def test_wrong_key(manager):
    sink = sink_for(manager.port, f"007 synthlog-lab any {'aa' * 32}")
    with pytest.raises(SendError, match="closed the connection") as caught:
        sink.write("fgt", "a=1")
    sink.close()
    assert "aa" * 32 not in caught.value.message and manager.bad == 1 and sink.sent == 0


def test_refused_with_a_reason():
    fake = FakeManager(mode="refuse")
    try:
        sink = sink_for(fake.port)
        with pytest.raises(SendError, match="refused agent 007: Incompatible version"):
            sink.write("fgt", "a=1")
        sink.close()
    finally:
        fake.close()


def test_no_answer(monkeypatch):
    monkeypatch.setattr("synthlog.output.wazuh_agent.ACK_TIMEOUT", 0.2)
    fake = FakeManager(mode="silent")
    try:
        sink = sink_for(fake.port)
        with pytest.raises(SendError, match="did not accept agent 007"):
            sink.write("fgt", "a=1")
        sink.close()
        assert not sink.confirmed
    finally:
        fake.close()


def test_unconfirmed_end_gives_a_warning(manager, monkeypatch):
    monkeypatch.setattr("synthlog.output.wazuh_agent.ACK_TIMEOUT", 0.3)
    sink = sink_for(manager.port)
    sink.write("fgt", "a=1")
    while sink._awaited:  # the keepalive sent on connect
        sink._read(1.0)
    manager.mode = "silent"
    sink.close()
    assert not sink.confirmed
    assert "may be missing" in sink.closing_warnings()[0]


# -- through the commands --------------------------------------------------------------------


def test_fire_windows_events(library, manager):
    out = f"wazuh-agent://127.0.0.1:{manager.port}"
    result = cli("fire", WIN, "-n", "5", "--allow-draft", "--start", START, "--out", out, "--json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)["data"]
    assert data["events"] == 5 and data["warnings"] == []
    assert len(manager.events) == 5
    assert all(e.startswith('f:EventChannel:{"Message":"') for e in manager.events)
    record = json.loads((Path(data["run_dir"]) / "run.json").read_text(encoding="utf-8"))
    assert record["sink"] == {
        "type": "wazuh-agent",
        "target": f"{out}?key_env=WAZUH_AGENT_KEY",
        "agent": {"id": "007", "name": "synthlog-lab"},
        "events_sent": 5,
        "confirmed": True,
    }
    assert RAW_KEY not in result.output + json.dumps(record)


def test_fire_failure_is_a_send_error(library, manager, monkeypatch):
    monkeypatch.setenv("WAZUH_AGENT_KEY", f"007 synthlog-lab any {'aa' * 32}")
    result = cli("fire", FGT, "-n", "2", "--out", f"wazuh-agent://127.0.0.1:{manager.port}")
    assert result.exit_code == 3


def test_eventchannel_representation_is_refused(library, manager, synthlog_home):
    shipped = Path(__file__).parents[2] / "profiles"  # the fixture has only one representation
    (synthlog_home / "config.yaml").write_text(f"library: {shipped.as_posix()}\n", "utf-8")
    out = f"wazuh-agent://127.0.0.1:{manager.port}"
    args = (
        "fire",
        WIN,
        "-n",
        "1",
        "--allow-draft",
        "--representation",
        "wazuh_eventchannel",
        "--out",
        out,
    )
    result = cli(*args)
    assert result.exit_code == 2 and "xml" in result.output
    assert manager.ids == []


def test_missing_key_variable(library, monkeypatch):
    monkeypatch.delenv("WAZUH_AGENT_KEY")
    result = cli("fire", FGT, "-n", "1", "--out", "wazuh-agent://127.0.0.1")
    assert result.exit_code == 2 and "WAZUH_AGENT_KEY is not set" in result.output


def test_dry_run_opens_nothing(library, manager):
    out = f"wazuh-agent://127.0.0.1:{manager.port}"
    result = cli("fire", WIN, "-n", "1", "--allow-draft", "--out", out, "--dry-run")
    assert result.exit_code == 0, result.output
    assert manager.ids == []


# -- enrollment ------------------------------------------------------------------------------


class PlainContext:
    """Stands in for TLS: the exchange inside it is what these tests look at."""

    def wrap_socket(self, raw, server_hostname=None):
        return raw


class FakeEnrollment:
    def __init__(self, answer: bytes) -> None:
        self.requests: list[bytes] = []
        self.answer = answer
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        conn, _ = self.server.accept()
        with conn:
            self.requests.append(conn.recv(4096))
            conn.sendall(self.answer)


@pytest.fixture
def plain_tls(monkeypatch):
    monkeypatch.setattr(wazuh_enroll, "tls_context", lambda ca, insecure: PlainContext())


def enroll_args(port: int, path: Path, *extra: str) -> list[str]:
    target = f"127.0.0.1:{port}"
    return ["wazuh-agent", "enroll", target, "--name", "synthlog-lab", "--key-file", str(path)] + [
        *extra
    ]


def test_enroll_writes_the_key_and_never_shows_it(tmp_path, plain_tls, monkeypatch):
    monkeypatch.setenv("ENROLL_PW", "s3cret-pw")
    server = FakeEnrollment(f"OSSEC K:'{KEY_LINE}'".encode())
    path = tmp_path / "lab.key"
    result = cli(*enroll_args(server.port, path, "--password-env", "ENROLL_PW", "--json"))
    assert result.exit_code == 0, result.output
    assert server.requests == [b"OSSEC PASS: s3cret-pw OSSEC A:'synthlog-lab'\n"]
    assert path.read_text(encoding="utf-8") == KEY_LINE + "\n"
    assert RAW_KEY not in result.output and "s3cret-pw" not in result.output
    data = json.loads(result.stdout)["data"]
    assert (data["id"], data["name"]) == ("007", "synthlog-lab")
    assert WazuhAgentSink(parse_wazuh_agent_uri(data["out"])).agent["id"] == "007"
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_enroll_refused_leaves_no_file(tmp_path, plain_tls):
    server = FakeEnrollment(b"ERROR: Duplicate agent name: synthlog-lab\n\nERROR: Unable to add")
    path = tmp_path / "lab.key"
    result = cli(*enroll_args(server.port, path))
    assert result.exit_code == 3 and "Duplicate agent name" in result.output
    assert not path.exists()


def test_enroll_never_overwrites_or_writes_into_a_repository(tmp_path, plain_tls):
    path = tmp_path / "lab.key"
    path.write_text("keep", encoding="utf-8")
    assert cli(*enroll_args(1, path)).exit_code == 2
    assert path.read_text(encoding="utf-8") == "keep"
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    result = cli(*enroll_args(1, tmp_path / "repo" / "lab.key"))
    assert result.exit_code == 2 and "git repository" in result.output


@pytest.mark.parametrize("name", ["x", "has space", "quote'name", "new\nline"])
def test_enroll_checks_the_name(name, tmp_path):
    args = ["wazuh-agent", "enroll", "127.0.0.1", "--key-file", str(tmp_path / "k")]
    assert cli(*args, "--name", name).exit_code == 2
