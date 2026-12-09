"""HTTP sink: `http(s)://host[:port]/path[?batch=N][&token_env=NAME]`.

Events are POSTed as NDJSON (`Content-Type: application/x-ndjson`), one event per line, in
batches of `batch` events (default 500) or one second, whichever comes first. The time limit
is checked when the next event arrives and when the sink is flushed or closed.

Each line is the event as rendered when that is a JSON object (JSON body formats). Any other
line (key=value, CSV, XML, syslog text) is wrapped as
`{"message": <line>, "host": <device hostname>, "profile": <profile id>}`; `profile` is left
out when unknown (a replay without `--profile`).

`token_env=NAME` sends `Authorization: Bearer <value of environment variable NAME>`. Only the
variable's name is accepted, never the token itself, and it is never logged or recorded.
A failed POST (connection error or a status outside 2xx) is tried three times with a short
backoff, then raises SendError. Batches are kept per device so that `--identity bind` can
send each device from its own address; nothing is sent until the first batch is full.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import httpx

from synthlog.errors import InputError, SendError

DEFAULT_BATCH = 500
MAX_BATCH = 100_000
FLUSH_SECONDS = 1.0
ATTEMPTS = 3
BACKOFF = (0.2, 0.5)  # seconds to wait before the 2nd and 3rd attempt
TIMEOUT = httpx.Timeout(10.0, connect=5.0)
CONTENT_TYPE = "application/x-ndjson"
_USAGE = "http(s)://host[:port]/path[?batch=N][&token_env=NAME]"
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")


@dataclass(frozen=True)
class HttpTarget:
    url: str  # where batches are POSTed (no synthlog options)
    batch: int
    token_env: str | None

    @property
    def uri(self) -> str:
        options = [f"batch={self.batch}"]
        if self.token_env:
            options.append(f"token_env={self.token_env}")
        return f"{self.url}?{'&'.join(options)}"


def parse_http_uri(spec: str) -> HttpTarget:
    """Validate an http(s) URI strictly; raise InputError (exit 2) on anything unexpected."""

    def bad(reason: str) -> InputError:
        return InputError(f"invalid http target '{spec}': {reason} (expected {_USAGE})")

    try:
        parts = urlsplit(spec)
        _ = parts.port  # raises ValueError for a bad port
    except ValueError as exc:
        raise bad(str(exc)) from None
    if parts.scheme not in ("http", "https"):
        raise bad("scheme must be 'http' or 'https'")
    if not parts.hostname:
        raise bad("missing host")
    if parts.username or parts.password:
        raise bad("credentials in the URL are not accepted; use token_env=NAME")
    if parts.fragment:
        raise bad("no fragment allowed")
    params: dict[str, str] = {}
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if key not in ("batch", "token_env"):
            raise bad(f"unknown option '{key}'")
        if key in params:
            raise bad(f"option '{key}' given twice")
        params[key] = value
    batch = DEFAULT_BATCH
    if "batch" in params:
        try:
            batch = int(params["batch"])
        except ValueError:
            raise bad(f"batch must be a whole number, got '{params['batch']}'") from None
        if not 1 <= batch <= MAX_BATCH:
            raise bad(f"batch must be between 1 and {MAX_BATCH}")
    token_env = params.get("token_env")
    if token_env is not None and not _ENV_NAME.match(token_env):
        raise bad(
            "token_env takes the NAME of an environment variable, not a token "
            "(letters, digits and '_' only)"
        )
    url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    return HttpTarget(url, batch, token_env)


def wrap_line(line: str, host: str, profile_id: str) -> bytes:
    """One NDJSON line: the event itself when it is a JSON object, else wrapped (see module)."""
    if line.startswith("{"):
        try:
            event = json.loads(line)
        except ValueError:
            event = None
        if isinstance(event, dict):
            if "\n" not in line and "\r" not in line:
                return line.encode("utf-8")
            return json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    wrapped: dict[str, str] = {"message": line, "host": host}
    if profile_id:
        wrapped["profile"] = profile_id
    return json.dumps(wrapped, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class _Batch:
    __slots__ = ("lines", "since")

    def __init__(self) -> None:
        self.lines: list[bytes] = []
        self.since = 0.0


class HttpSink:
    type = "http"
    supports_bind = True

    def __init__(
        self,
        target: HttpTarget,
        *,
        environ: Mapping[str, str] | None = None,
        transport_factory: Callable[[str | None], httpx.BaseTransport] | None = None,
        sleep: Callable[[float], None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.destination = target
        self.target = target.uri
        self.outputs: list[str] = []
        self.sent = 0  # events in batches the server accepted
        self.failed = 0  # events in batches that could not be delivered
        self.requests = 0  # successful POSTs
        self._token: str | None = None
        if target.token_env:
            value = (os.environ if environ is None else environ).get(target.token_env)
            if not value:
                raise InputError(
                    f"environment variable {target.token_env} is not set; "
                    "it must hold the bearer token for the http target"
                )
            self._token = value
        self._transport_factory = transport_factory or self._default_transport
        self._sleep = sleep or time.sleep
        self._clock = clock or time.monotonic
        self._hosts: dict[str, str] = {}
        self._binds: dict[str, str] = {}
        self._clients: dict[str, httpx.Client] = {}  # by source ip, "" = any
        self._batches: dict[str, _Batch] = {}  # by device id

    def __repr__(self) -> str:  # never show the token
        return f"HttpSink({self.target})"

    @staticmethod
    def _default_transport(source_ip: str | None) -> httpx.BaseTransport:
        return httpx.HTTPTransport(local_address=source_ip)

    def configure(self, hosts: Mapping[str, str], bind: Mapping[str, str] | None) -> None:
        """`hosts`: device id to hostname (for wrapped lines); `bind`: device id to address."""
        self._hosts = dict(hosts)
        self._binds = dict(bind or {})

    def _client(self, device_id: str) -> httpx.Client:
        key = self._binds.get(device_id, "")
        client = self._clients.get(key)
        if client is None:
            client = httpx.Client(transport=self._transport_factory(key or None), timeout=TIMEOUT)
            self._clients[key] = client
        return client

    def write(self, device_id: str, line: str, profile_id: str = "") -> None:
        batch = self._batches.get(device_id)
        if batch is None:
            batch = self._batches[device_id] = _Batch()
        if not batch.lines:
            batch.since = self._clock()
        batch.lines.append(wrap_line(line, self._hosts.get(device_id, device_id), profile_id))
        if (
            len(batch.lines) >= self.destination.batch
            or self._clock() - batch.since >= FLUSH_SECONDS
        ):
            self._send(device_id, batch)

    def _send(self, device_id: str, batch: _Batch) -> None:
        lines, batch.lines = batch.lines, []
        if not lines:
            return
        body = b"\n".join(lines) + b"\n"
        headers = {"Content-Type": CONTENT_TYPE}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        client = self._client(device_id)
        reason = ""
        for attempt in range(ATTEMPTS):
            if attempt:
                self._sleep(BACKOFF[min(attempt, len(BACKOFF)) - 1])
            try:
                response = client.post(self.destination.url, content=body, headers=headers)
            except httpx.HTTPError as exc:
                reason = f"{type(exc).__name__}: {exc}"
                continue
            if 200 <= response.status_code < 300:
                self.sent += len(lines)
                self.requests += 1
                return
            reason = f"HTTP {response.status_code}"
        self.failed += len(lines)
        raise SendError(
            f"post to {self.destination.url} failed after {ATTEMPTS} attempts "
            f"({reason}); {self.sent} event(s) delivered, {len(lines)} lost in this batch"
        )

    def flush(self) -> None:
        """Send what is buffered. Raises SendError when a batch cannot be delivered."""
        for device_id, batch in self._batches.items():
            self._send(device_id, batch)

    def close(self) -> None:
        """Best effort final flush (errors are counted in `failed`, not raised), then close."""
        try:
            for device_id, batch in self._batches.items():
                try:
                    self._send(device_id, batch)
                except SendError:
                    pass
        finally:
            for client in self._clients.values():
                client.close()
            self._clients.clear()
