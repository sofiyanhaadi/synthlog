"""Sinks: where rendered log lines go: stdout, files per device, or a network receiver."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import BinaryIO, Protocol

from synthlog.errors import InputError
from synthlog.output.http import HttpSink, parse_http_uri
from synthlog.output.syslog import SyslogSink, parse_syslog_uri
from synthlog.output.wazuh_agent import WazuhAgentSink, parse_wazuh_agent_uri


class Sink(Protocol):
    type: str
    target: str  # "-" or the absolute folder
    outputs: list[str]  # "-" or the files written

    def write(self, device_id: str, line: str, profile_id: str = "") -> None: ...

    def flush(self) -> None: ...

    def close(self) -> None: ...


class StdoutSink:
    type = "stdout"
    target = "-"

    def __init__(self) -> None:
        self._stream = sys.stdout
        self.outputs = ["-"]

    def write(self, device_id: str, line: str, profile_id: str = "") -> None:
        data = (line + "\n").encode("utf-8")
        buffer = getattr(self._stream, "buffer", None)
        if buffer is not None:  # bytes keep "\n" as is on Windows
            buffer.write(data)
        else:
            self._stream.write(line + "\n")

    def flush(self) -> None:
        self._stream.flush()

    def close(self) -> None:
        self._stream.flush()


class FileSink:
    type = "file"

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.target = str(folder)
        self.outputs: list[str] = []
        self._files: dict[str, BinaryIO] = {}

    def write(self, device_id: str, line: str, profile_id: str = "") -> None:
        handle = self._files.get(device_id)
        if handle is None:
            path = self.folder / f"{device_id}.log"
            try:
                self.folder.mkdir(parents=True, exist_ok=True)
                handle = path.open("ab")
            except OSError as exc:
                raise InputError(f"cannot write {path}: {exc.strerror or exc}") from exc
            self._files[device_id] = handle
            self.outputs.append(str(path))
        handle.write((line + "\n").encode("utf-8"))

    def flush(self) -> None:
        """Files are flushed when closed."""

    def close(self) -> None:
        for handle in self._files.values():
            handle.close()


def open_sink(spec: str, workspace_dir: Path) -> Sink:
    """Create a sink from `--out`: `-`, `file:<dir>` (relative to the workspace), syslog, http
    or wazuh-agent.

    Creating a sink never writes or connects; that happens on the first `write`.
    """
    if spec == "-":
        return StdoutSink()
    scheme, sep, rest = spec.partition(":")
    if scheme == "file" and sep and rest:
        folder = Path(rest).expanduser()
        if not folder.is_absolute():
            folder = workspace_dir / folder
        return FileSink(folder)
    if scheme == "syslog":
        return SyslogSink(parse_syslog_uri(spec))
    if scheme in ("http", "https"):
        return HttpSink(parse_http_uri(spec))
    if scheme == "wazuh-agent":
        return WazuhAgentSink(parse_wazuh_agent_uri(spec))
    raise InputError(
        f"unknown output '{spec}'; use '-', 'file:<dir>', 'syslog://host:port?proto=udp|tcp', "
        "'http(s)://host:port/path', 'wazuh-agent://host:port' or '@name'"
    )
