"""Wazuh agent enrollment (TCP 1515, TLS): register an agent name and receive its key.

One request line, one answer:

    [OSSEC PASS: <password> ]OSSEC A:'<name>'\\n   ->   OSSEC K:'<id> <name> <ip> <key>'

Any other answer holds one or more `ERROR: <reason>`.
"""

from __future__ import annotations

import re
import socket
import ssl

from synthlog.errors import InputError, SendError
from synthlog.output.wazuh_protocol import AgentKey, parse_agent_key

DEFAULT_PORT = 1515
TIMEOUT = 10.0
MAX_ANSWER = 65_536
AGENT_NAME = re.compile(r"^[A-Za-z0-9._-]{2,128}$")
_ANSWER = re.compile(r"OSSEC K:'([^']+)'")
_ERROR = re.compile(r"ERROR: ([^\r\n\x00]+)")


def tls_context(ca_cert: str | None, insecure: bool) -> ssl.SSLContext:
    """Verify against `ca_cert` (or the system's CAs), or not at all when `insecure`.

    With `ca_cert` the host name is not compared: the certificate a Wazuh manager creates for
    itself names no host. Trusting exactly that certificate is the stronger check anyway.
    """
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    elif ca_cert is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        try:
            context.load_verify_locations(cafile=ca_cert)
        except (OSError, ssl.SSLError) as exc:
            raise InputError(f"cannot use --ca-cert {ca_cert}: {exc}", path=ca_cert) from None
    return context


def request(name: str, password: str | None) -> bytes:
    prefix = f"OSSEC PASS: {password} " if password else ""
    return f"{prefix}OSSEC A:'{name}'\n".encode()


def parse_answer(text: str, name: str) -> AgentKey:
    match = _ANSWER.search(text)
    if match is None:
        reason = _ERROR.search(text)
        raise SendError(
            f"the Wazuh manager refused to register '{name}': "
            + (reason[1].strip() if reason else "no key in its answer")
        )
    return parse_agent_key(match[1], "the manager's answer")


def enroll(host: str, port: int, name: str, password: str | None, tls: ssl.SSLContext) -> AgentKey:
    """Register `name`. Raises SendError when the manager cannot be reached or says no."""
    where = f"{host}:{port}"
    answer = b""
    try:
        with (
            socket.create_connection((host, port), timeout=TIMEOUT) as raw,
            tls.wrap_socket(raw, server_hostname=host) as conn,
        ):
            conn.sendall(request(name, password))
            while len(answer) < MAX_ANSWER and not _ANSWER.search(answer.decode("utf-8", "ignore")):
                try:
                    data = conn.recv(4096)
                except ssl.SSLError:  # closed without a TLS goodbye: keep what was read
                    break
                if not data:
                    break
                answer += data
    except ssl.SSLCertVerificationError as exc:
        raise SendError(
            f"the certificate of {where} is not trusted ({exc.verify_message}); pass its "
            "certificate with --ca-cert, or use --insecure in a lab"
        ) from None
    except OSError as exc:
        raise SendError(f"enrollment at {where} failed: {exc}") from None
    return parse_answer(answer.decode("utf-8", "replace"), name)
