"""The Wazuh agent protocol, as far as a log sender needs it: keys, messages and frames.

Written for interoperability; the format was read from the Wazuh 4.9.0 source (GPLv2). No Wazuh
code is included. A message to the manager is built in these steps:

    body   = "%05d%010d:%04d:" % (random, global counter, local counter) + payload
    packed = zlib(md5hex(body) + body), with 1 to 8 "!" in front, up to a multiple of 8 bytes
    sealed = "!<agent id>!#AES:" + AES-256-CBC(packed)
    frame  = little-endian uint32 length + sealed        (TCP only)

The AES key is the MD5 (hex text) of the key in the agent's `client.keys` line, the IV is fixed.

Payloads that start with `#!-` control the session (startup, keepalive, shutdown); the manager
answers each of them, except shutdown, with an ack. All other payloads are events:
`<queue>:<location>:<message>`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import struct
import zlib
from dataclasses import dataclass, field

from synthlog.errors import InputError
from synthlog.output.aes import Aes256Cbc

CONTROL = b"#!-"
ACK = b"#!-agent ack "
SHUTDOWN = b"#!-agent shutdown "
ERROR = b"#!-err "
QUEUE_LOG = "1"  # a line read from a log file
QUEUE_EVENTCHANNEL = "f"  # a Windows event read from the event log
# Announced to the manager. A manager refuses agents newer than itself, so this is the oldest
# version that uses this protocol.
AGENT_VERSION = "v4.0.0"
MAX_PAYLOAD = 65_000  # the manager's buffer is 64 KiB, headers included
MAX_FRAME = 1 << 20  # more than that from the manager means the stream is out of step
LOCAL_MAX = 9_997

_IV = b"FEDCBA0987654321"
_TOKEN = b"#AES:"
_HEADER = 21  # random (5), global counter (10), ":", local counter (4), ":"
_UNSAFE = re.compile(r"[:|\s]")
_KEY_LINE = re.compile(r"^(\d{3,10}) ([A-Za-z0-9._-]{2,128}) (\S{1,64}) (\S{16,256})$")


class ProtocolError(ValueError):
    """A message that cannot be read: damaged, or sealed with another key."""


@dataclass(frozen=True)
class AgentKey:
    """One `client.keys` line. The key itself never shows up in a repr or an error."""

    id: str
    name: str
    ip: str
    key: str = field(repr=False)

    @property
    def line(self) -> str:
        return f"{self.id} {self.name} {self.ip} {self.key}"


def parse_agent_key(text: str, where: str) -> AgentKey:
    """Read `<id> <name> <ip> <key>`, or the base64 of it that the Wazuh API and tools export.

    `where` names the source in errors; the text itself is never quoted.
    """
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) == 1:
        line = lines[0]
        if " " not in line:
            try:
                line = base64.b64decode(line, validate=True).decode("utf-8").strip()
            except (binascii.Error, UnicodeDecodeError):
                line = ""
        match = _KEY_LINE.match(line)
        if match:
            return AgentKey(*match.groups())
    raise InputError(
        f"{where} does not hold one Wazuh agent key: expected one line '<id> <name> <ip> <key>' "
        "(as in client.keys), or that line in base64"
    )


class Channel:
    """Seals and opens messages for one agent. Keeps the counters of the messages sent."""

    def __init__(self, key: AgentKey, *, first_global: int) -> None:
        self._cipher = Aes256Cbc(hashlib.md5(key.key.encode()).hexdigest().encode(), _IV)
        self._prefix = b"!" + key.id.encode() + b"!" + _TOKEN
        self._global = first_global
        self._local = 0

    def seal(self, payload: bytes, rand: int = 0) -> bytes:
        if self._local >= LOCAL_MAX:
            self._local = 0
            self._global += 1
        self._local += 1
        body = b"%05d%010d:%04d:" % (rand, self._global, self._local) + payload
        packed = zlib.compress(hashlib.md5(body).hexdigest().encode() + body)
        fill = b"!" * (8 - len(packed) % 8)
        return self._prefix + self._cipher.encrypt(fill + packed)

    def open(self, sealed: bytes) -> bytes:
        """The payload of a message from the manager. Raises ProtocolError."""
        start = sealed.find(_TOKEN, 0, 24)
        if start < 0:
            raise ProtocolError("not an AES message")
        try:
            packed = self._cipher.decrypt(sealed[start + len(_TOKEN) :]).lstrip(b"!")
            text = zlib.decompress(packed)
        except (ValueError, zlib.error):
            raise ProtocolError("cannot decrypt the message with this key") from None
        digest, body = text[:32], text[32:]
        if hashlib.md5(body).hexdigest().encode() != digest or len(body) < _HEADER:
            raise ProtocolError("checksum mismatch")
        return body[_HEADER:]


def frame(sealed: bytes) -> bytes:
    return struct.pack("<I", len(sealed)) + sealed


def take_frame(buffer: bytearray) -> bytes | None:
    """Remove and return the first complete frame of `buffer`, or None when there is none yet."""
    if len(buffer) < 4:
        return None
    (size,) = struct.unpack_from("<I", buffer)
    if size > MAX_FRAME:
        raise ProtocolError(f"frame of {size} bytes")
    if len(buffer) < 4 + size:
        return None
    sealed = bytes(buffer[4 : 4 + size])
    del buffer[: 4 + size]
    return sealed


def startup() -> bytes:
    return b"#!-agent startup " + json.dumps({"version": AGENT_VERSION}).encode()


def keepalive(tool_version: str) -> bytes:
    """Agent information, shown by the manager. It says openly that this is synthlog."""
    system = f"Linux |synthlog |0 |synthetic |x86_64 [synthlog|synthlog: {tool_version}]"
    return f"#!-{system} - Wazuh {AGENT_VERSION}\nx merged.mg\n".encode()


def event(queue: str, location: str, message: str) -> bytes:
    """`<queue>:<location>:<message>`. `:` and `|` would end the location early."""
    return f"{queue}:{_UNSAFE.sub('_', location)}:{message}".encode()
