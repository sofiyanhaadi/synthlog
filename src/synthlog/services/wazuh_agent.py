"""`wazuh-agent enroll`: register a synthlog agent on a Wazuh manager."""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import quote, urlsplit

from synthlog.errors import InputError
from synthlog.models.wazuh_agent import AgentEnrolled
from synthlog.output import wazuh_enroll
from synthlog.output.wazuh_agent import DEFAULT_PORT as EVENT_PORT


def _parse_manager(manager: str) -> tuple[str, int]:
    host: str | None = None
    port: int | None = None
    rest = ""
    try:
        parts = urlsplit(f"//{manager}")
        host, port = parts.hostname, parts.port
        rest = parts.path + parts.query + parts.fragment
    except ValueError:
        host = None
    if not host or port == 0 or rest or "@" in manager:
        raise InputError("invalid manager; use host or host:port (default port 1515)")
    return host, port or wazuh_enroll.DEFAULT_PORT


def _new_key_file(value: str) -> Path:
    """An absolute path that does not exist yet and is not inside a git repository."""
    path = Path(value).expanduser().absolute()
    if path.exists():
        raise InputError(f"key file already exists: {path}; it is never overwritten")
    if not path.parent.is_dir():
        raise InputError(f"folder of the key file does not exist: {path.parent}")
    for folder in path.resolve().parents:
        if (folder / ".git").exists():
            raise InputError(
                f"the key file would be inside the git repository {folder}; "
                "choose a place that cannot be committed, such as your home folder"
            )
    return path


def enroll(
    manager: str,
    *,
    name: str,
    key_file: str,
    password_env: str | None = None,
    ca_cert: str | None = None,
    insecure: bool = False,
) -> AgentEnrolled:
    """Register agent `name` and write its key to `key_file` (new, readable by you only)."""
    host, port = _parse_manager(manager)
    if not wazuh_enroll.AGENT_NAME.match(name):
        raise InputError(
            f"invalid agent name '{name}'; use 2 to 128 letters, digits, '.', '_' or '-'"
        )
    if ca_cert and insecure:
        raise InputError("--ca-cert and --insecure cannot be used together")
    if ca_cert and not Path(ca_cert).is_file():
        raise InputError(f"--ca-cert file not found: {ca_cert}", path=ca_cert)
    password = None
    if password_env is not None:
        password = os.environ.get(password_env)
        if not password:
            raise InputError("the environment variable named by --password-env is not set")
        if "\n" in password or "\r" in password:
            raise InputError(f"environment variable {password_env} holds more than one line")
    tls = wazuh_enroll.tls_context(ca_cert, insecure)
    path = _new_key_file(key_file)
    # Created before asking the manager: a key that cannot be saved would be lost.
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        raise InputError(f"cannot create key file {path}: {exc.strerror or exc}") from exc
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as file:
            agent = wazuh_enroll.enroll(host, port, name, password, tls)
            file.write(agent.line + "\n")
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    shown = f"[{host}]" if ":" in host else host
    warnings = []
    if insecure:
        warnings.append("TLS certificate verification is disabled (--insecure)")
    return AgentEnrolled(
        id=agent.id,
        name=agent.name,
        manager=f"{shown}:{port}",
        key_file=str(path),
        out=f"wazuh-agent://{shown}:{EVENT_PORT}?key_file={quote(path.as_posix(), safe='/:~')}",
        warnings=warnings,
    )
