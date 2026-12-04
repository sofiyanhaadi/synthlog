"""Syslog sink: `syslog://host:port?proto=udp|tcp[&framing=lf|octet]`.

Lines are sent exactly as rendered (the profile's envelope already holds the PRI/header).
UDP sends one datagram per message. TCP uses newline framing (default) or RFC 6587
octet-counting (`<len> <msg>`, len in bytes). Connections are opened on the first write, so
building or parsing a sink never touches the network.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from synthlog.errors import InputError, SendError

DEFAULT_PORT = 514
CONNECT_TIMEOUT = 5.0  # seconds, for resolving and connecting a TCP target
SEND_TIMEOUT = 10.0
_USAGE = "syslog://host[:port]?proto=udp|tcp[&framing=lf|octet]"


@dataclass(frozen=True)
class SyslogTarget:
    host: str
    port: int
    proto: str
    framing: str  # "lf" or "octet"; only meaningful for tcp

    @property
    def uri(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        base = f"syslog://{host}:{self.port}?proto={self.proto}"
        return f"{base}&framing={self.framing}" if self.proto == "tcp" else base


def parse_syslog_uri(spec: str) -> SyslogTarget:
    """Validate a syslog URI strictly; raise InputError (exit 2) on anything unexpected."""

    def bad(reason: str) -> InputError:
        return InputError(f"invalid syslog target '{spec}': {reason} (expected {_USAGE})")

    try:
        parts = urlsplit(spec)
        port = parts.port
    except ValueError as exc:
        raise bad(str(exc)) from None
    if parts.scheme != "syslog":
        raise bad("scheme must be 'syslog'")
    if not parts.hostname:
        raise bad("missing host")
    if parts.path not in ("", "/") or parts.fragment or parts.username or parts.password:
        raise bad("only host, port and query are allowed")
    if port is not None and not 1 <= port <= 65535:
        raise bad(f"port {port} is out of range 1-65535")
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    params: dict[str, str] = {}
    for key, value in pairs:
        if key not in ("proto", "framing"):
            raise bad(f"unknown option '{key}'")
        if key in params:
            raise bad(f"option '{key}' given twice")
        params[key] = value
    proto = params.get("proto", "udp")
    if proto not in ("udp", "tcp"):
        raise bad(f"proto must be 'udp' or 'tcp', got '{proto}'")
    framing = params.get("framing", "lf")
    if framing not in ("lf", "octet"):
        raise bad(f"framing must be 'lf' or 'octet', got '{framing}'")
    if "framing" in params and proto != "tcp":
        raise bad("framing applies to proto=tcp only")
    return SyslogTarget(parts.hostname, port or DEFAULT_PORT, proto, framing)


class SyslogSink:
    type = "syslog"

    def __init__(self, target: SyslogTarget) -> None:
        self.destination = target
        self.target = target.uri
        self.outputs: list[str] = []
        self.sent = 0  # messages handed to the network without error
        self._sock: socket.socket | None = None
        self._addr: tuple | None = None

    def _open(self) -> socket.socket:
        t = self.destination
        kind = socket.SOCK_DGRAM if t.proto == "udp" else socket.SOCK_STREAM
        try:
            infos = socket.getaddrinfo(t.host, t.port, type=kind)
        except OSError as exc:
            raise SendError(f"cannot resolve {t.host}: {exc}") from exc
        last: OSError | None = None
        for family, socktype, proto, _, addr in infos:
            sock = socket.socket(family, socktype, proto)
            try:
                if t.proto == "tcp":
                    sock.settimeout(CONNECT_TIMEOUT)
                    sock.connect(addr)
                    sock.settimeout(SEND_TIMEOUT)
                else:
                    self._addr = addr
            except OSError as exc:
                sock.close()
                last = exc
                continue
            return sock
        raise SendError(f"cannot connect to {self.target}: {last}") from last

    def write(self, device_id: str, line: str) -> None:
        payload = line.encode("utf-8")
        t = self.destination
        if self._sock is None:
            self._sock = self._open()
        try:
            if t.proto == "udp":
                self._sock.sendto(payload, self._addr)
            elif t.framing == "octet":
                self._sock.sendall(str(len(payload)).encode("ascii") + b" " + payload)
            else:
                self._sock.sendall(payload + b"\n")
        except OSError as exc:
            raise SendError(f"send to {self.target} failed after {self.sent}: {exc}") from exc
        self.sent += 1

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None
