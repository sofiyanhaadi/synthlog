"""Wazuh agent sink: `wazuh-agent://host[:1514][?key_env=NAME | ?key_file=PATH]`.

Sends the lines as one registered Wazuh agent over TCP, so that the manager treats them like
agent input. That matters for Windows events: only events from an agent's event channel reach
Wazuh's Windows rules.

- A Windows event in XML goes to the event channel queue as `{"Message": ..., "Event": <xml>}`.
- Every other line goes to the log file queue without its syslog `<PRI>`, with the location
  `synthlog-<device id>`.

The agent's key comes from an environment variable (default `WAZUH_AGENT_KEY`) or from a file,
never from the URI, and is never logged or recorded. All devices share the one agent.

The session opens on the first write: startup, wait for the manager's ack, keepalive. `close`
sends one more keepalive and waits for its ack. The manager reads a connection in order, so that
ack shows that it read everything before it; without it `confirmed` stays False. Anything else
the manager sends (shared configuration, commands) is read and ignored.
"""

from __future__ import annotations

import json
import os
import re
import select
import socket
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from synthlog import __version__
from synthlog.errors import InputError, SendError
from synthlog.output import wazuh_protocol as protocol
from synthlog.render.formats.wazuh_eventchannel import message_text
from synthlog.validate.parsers.xml import XmlParseError, parse_xml

DEFAULT_PORT = 1514
DEFAULT_KEY_ENV = "WAZUH_AGENT_KEY"
CONNECT_TIMEOUT = 5.0
SEND_TIMEOUT = 10.0
ACK_TIMEOUT = 10.0
KEEPALIVE_SECONDS = 10.0
MAX_REPLY = 4096  # longer messages from the manager are shared files: skipped unread
_USAGE = "wazuh-agent://host[:port][?key_env=NAME | ?key_file=PATH]"
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_PRI = re.compile(r"^<\d{1,3}>")


@dataclass(frozen=True)
class WazuhAgentTarget:
    host: str
    port: int
    key_env: str | None  # exactly one of the two is set
    key_file: str | None

    @property
    def uri(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        option = f"key_env={self.key_env}" if self.key_env else f"key_file={self.key_file}"
        return f"wazuh-agent://{host}:{self.port}?{option}"


def parse_wazuh_agent_uri(spec: str) -> WazuhAgentTarget:
    """Validate the URI strictly; raise InputError (exit 2) on anything unexpected."""

    def bad(reason: str) -> InputError:
        # the query is left out: someone may have put the key itself there
        return InputError(
            f"invalid wazuh-agent target '{spec.partition('?')[0]}': {reason} (expected {_USAGE})"
        )

    try:
        parts = urlsplit(spec)
        port = parts.port
    except ValueError as exc:
        raise bad(str(exc)) from None
    if parts.scheme != "wazuh-agent":
        raise bad("scheme must be 'wazuh-agent'")
    if parts.username or parts.password:
        raise InputError(
            f"invalid wazuh-agent target: no credentials in the URI (expected {_USAGE})"
        )
    if not parts.hostname:
        raise bad("missing host")
    if parts.path not in ("", "/") or parts.fragment:
        raise bad("only host, port and query are allowed")
    if port == 0:
        raise bad("port 0 is out of range 1-65535")
    params: dict[str, str] = {}
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if name not in ("key_env", "key_file"):
            raise bad("the only options are key_env and key_file")
        if name in params:
            raise bad(f"option '{name}' given twice")
        params[name] = value
    if len(params) == 2:
        raise bad("give key_env or key_file, not both")
    key_file = params.get("key_file")
    if key_file is not None:
        if not Path(key_file).expanduser().is_absolute():
            raise bad("key_file must be an absolute path (or start with ~)")
        return WazuhAgentTarget(parts.hostname, port or DEFAULT_PORT, None, key_file)
    key_env = params.get("key_env", DEFAULT_KEY_ENV)
    if not _ENV_NAME.match(key_env):
        raise bad("key_env takes the NAME of an environment variable, not the key itself")
    return WazuhAgentTarget(parts.hostname, port or DEFAULT_PORT, key_env, None)


def load_key(
    target: WazuhAgentTarget, environ: Mapping[str, str] | None = None
) -> protocol.AgentKey:
    if target.key_file is not None:
        path = Path(target.key_file).expanduser()
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            reason = getattr(exc, "strerror", None) or "not a text file"
            raise InputError(f"cannot read the agent key file {path}: {reason}") from None
        return protocol.parse_agent_key(text, f"key file {path}")
    assert target.key_env is not None
    value = (os.environ if environ is None else environ).get(target.key_env)
    if not value:
        raise InputError(
            f"environment variable {target.key_env} is not set; it must hold the key of a "
            "registered Wazuh agent (see 'synthlog wazuh-agent enroll --help')"
        )
    return protocol.parse_agent_key(value, f"environment variable {target.key_env}")


def event_payload(device_id: str, line: str) -> bytes:
    """The agent message for one rendered line (see the module text)."""
    if line.startswith("<Event"):
        try:
            pairs = parse_xml(line)
        except XmlParseError:  # e.g. a replayed event with more sections: no message text
            pairs = []
        system = {p.key: p.value for p in pairs if p.key.startswith("System.")}
        values = [p.value for p in pairs if p.key.startswith("EventData.")]
        message = message_text(
            system.get("System.Provider.Name", ""),
            system.get("System.EventID", ""),
            system.get("System.Version", "0"),
            values,
        )
        document = json.dumps(
            {"Message": message or "", "Event": line}, ensure_ascii=False, separators=(",", ":")
        )
        payload = protocol.event(protocol.QUEUE_EVENTCHANNEL, "EventChannel", document)
    else:
        payload = protocol.event(
            protocol.QUEUE_LOG, f"synthlog-{device_id}", _PRI.sub("", line, count=1)
        )
    if len(payload) > protocol.MAX_PAYLOAD:
        raise SendError(
            f"a line of {len(payload)} bytes is too long for the agent protocol "
            f"(limit {protocol.MAX_PAYLOAD})"
        )
    return payload


class WazuhAgentSink:
    type = "wazuh-agent"

    def __init__(
        self,
        target: WazuhAgentTarget,
        *,
        environ: Mapping[str, str] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.destination = target
        self.target = target.uri
        self.outputs: list[str] = []
        self.sent = 0  # events handed to the network without error
        self.confirmed = False  # the manager acknowledged the end of the session
        self._key = load_key(target, environ)
        self._clock = clock or time.monotonic
        self._sock: socket.socket | None = None
        self._channel: protocol.Channel | None = None
        self._buffer = bytearray()
        self._awaited = 0  # control messages the manager has not acknowledged yet
        self._last_keepalive = 0.0
        self._broken = False

    def __repr__(self) -> str:  # never show the key
        return f"WazuhAgentSink({self.target}, agent {self._key.id})"

    @property
    def agent(self) -> dict[str, str]:
        return {"id": self._key.id, "name": self._key.name}

    # -- session ---------------------------------------------------------------------------

    def _connect(self) -> None:
        t = self.destination
        try:
            self._sock = socket.create_connection((t.host, t.port), timeout=CONNECT_TIMEOUT)
        except OSError as exc:
            raise SendError(f"cannot connect to {self.target}: {exc}") from exc
        self._sock.settimeout(SEND_TIMEOUT)
        # A manager may refuse counters that are not higher than the last ones it saw from this
        # agent. Starting from the time keeps them rising from run to run without a state file.
        self._channel = protocol.Channel(self._key, first_global=int(time.time()))
        self._buffer.clear()
        self._awaited = 0
        self._control(protocol.startup())
        if not self._wait_for_acks(ACK_TIMEOUT):
            raise self._refused()
        self._keepalive()

    def _refused(self) -> SendError:
        self._broken = True
        return SendError(
            f"the Wazuh manager at {self.destination.host}:{self.destination.port} did not accept "
            f"agent {self._key.id} ({self._key.name}): check that the agent is registered there "
            "with this key, and that no other sender uses it now. A new agent can take about "
            "ten seconds to become known"
        )

    def _send(self, payload: bytes) -> None:
        assert self._sock is not None and self._channel is not None
        sealed = self._channel.seal(payload, int.from_bytes(os.urandom(2), "big"))
        try:
            self._sock.sendall(protocol.frame(sealed))
        except OSError as exc:
            self._broken = True
            raise SendError(f"send to {self.target} failed after {self.sent}: {exc}") from exc

    def _control(self, payload: bytes) -> None:
        self._send(payload)
        self._awaited += 1

    def _keepalive(self) -> None:
        self._control(protocol.keepalive(__version__))
        self._last_keepalive = self._clock()

    def _read(self, timeout: float) -> bool:
        """Handle what the manager sent within `timeout`. False when nothing came."""
        assert self._sock is not None
        try:
            if not select.select([self._sock], [], [], timeout)[0]:
                return False
            data = self._sock.recv(65536)
        except OSError as exc:
            self._broken = True
            raise SendError(f"connection to {self.target} lost: {exc}") from exc
        if not data:
            self._broken = True
            raise SendError(
                f"the Wazuh manager closed the connection after {self.sent} event(s); "
                f"check the key of agent {self._key.id} and the manager's ossec.log"
            )
        self._buffer += data
        while True:
            try:
                sealed = protocol.take_frame(self._buffer)
            except protocol.ProtocolError as exc:
                self._broken = True
                raise SendError(f"unexpected data from {self.target}: {exc}") from None
            if sealed is None:
                return True
            if len(sealed) <= MAX_REPLY:
                self._reply(sealed)

    def _reply(self, sealed: bytes) -> None:
        assert self._channel is not None
        try:
            payload = self._channel.open(sealed)
        except protocol.ProtocolError:
            return
        if payload.startswith(protocol.ACK):
            self._awaited = max(0, self._awaited - 1)
        elif payload.startswith(protocol.ERROR):
            self._broken = True
            try:
                reason = str(json.loads(payload[len(protocol.ERROR) :])["message"])
            except (ValueError, KeyError, TypeError):
                reason = "no reason given"
            raise SendError(f"the Wazuh manager refused agent {self._key.id}: {reason}")

    def _wait_for_acks(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while self._awaited:
            left = deadline - time.monotonic()
            if left <= 0 or not self._read(left):
                return False
        return True

    # -- Sink ------------------------------------------------------------------------------

    def write(self, device_id: str, line: str, profile_id: str = "") -> None:
        payload = event_payload(device_id, line)
        if self._sock is None:
            self._connect()
        elif self._clock() - self._last_keepalive >= KEEPALIVE_SECONDS:
            self._keepalive()
            while self._read(0):
                pass
        self._send(payload)
        self.sent += 1

    def flush(self) -> None:
        """Nothing is buffered."""

    def close(self) -> None:
        """Ask the manager to confirm the session, then end it. Never raises."""
        if self._sock is None:
            return
        try:
            if not self._broken:
                self._keepalive()
                self.confirmed = self._wait_for_acks(ACK_TIMEOUT)
                self._send(protocol.SHUTDOWN)
        except SendError:
            pass
        finally:
            self._sock.close()
            self._sock = None

    def closing_warnings(self) -> list[str]:
        """What the user should know once the sink is closed."""
        if self.confirmed or not self.sent:
            return []
        return [
            f"the Wazuh manager did not confirm the end of the session: some of the {self.sent} "
            "event(s) sent may be missing there"
        ]
