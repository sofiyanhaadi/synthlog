"""Wazuh API client: the few calls needed to run lines through `/logtest`.

Credentials come only from WAZUH_API_USER and WAZUH_API_PASSWORD. They and the session token
are never put in a message, a result or a repr.
"""

from __future__ import annotations

import os
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from synthlog.errors import InputError, SendError

USER_ENV = "WAZUH_API_USER"
PASSWORD_ENV = "WAZUH_API_PASSWORD"
TIMEOUT = 10.0
LOCATION = "synthlog"
LOG_FORMAT = "syslog"

# Tests set this to an httpx.MockTransport; production leaves it None (real network).
TRANSPORT: httpx.BaseTransport | None = None


@dataclass(frozen=True)
class LogtestResult:
    """What `/logtest` made of one line."""

    decoder: str | None = None
    parent: str | None = None
    rule_id: str | None = None
    rule_level: int | None = None
    rule_description: str | None = None
    data: dict[str, Any] | None = None  # decoded fields (`output.data`)

    def has_field(self, path: str) -> bool:
        """True when the dotted `path` was decoded with a non-empty value."""
        node: Any = self.data
        for part in path.split("."):
            if not isinstance(node, dict) or part not in node:
                return False
            node = node[part]
        return node not in (None, "", [], {})

    def matched(self, accepted: list[str]) -> str | None:
        """The accepted decoder this line was decoded by (as name or parent), if any."""
        for name in (self.decoder, self.parent):
            if name and name in accepted:
                return name
        return None


class WazuhClient:
    def __init__(
        self,
        base_url: str,
        user: str,
        password: str,
        *,
        verify: bool | str = True,
        transport: httpx.BaseTransport | None = None,
        timeout: float = TIMEOUT,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._secrets = [s for s in (user, password) if s]
        self._auth = (user, password)
        self._token: str | None = None
        self._session: str | None = None
        context: bool | ssl.SSLContext = verify if isinstance(verify, bool) else _context(verify)
        self._http = httpx.Client(
            base_url=self.base_url,
            transport=transport or TRANSPORT,
            verify=context,
            timeout=timeout,
        )

    def __repr__(self) -> str:
        return f"WazuhClient({self.base_url})"

    # --- plumbing -----------------------------------------------------------------------

    def _scrub(self, text: str) -> str:
        for secret in [*self._secrets, self._token or "", self._session or ""]:
            if secret:
                text = text.replace(secret, "***")
        return text

    def _fail(self, message: str) -> SendError:
        return SendError(self._scrub(message))

    def _send(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        try:
            response = self._http.request(method, path, **kwargs)
        except httpx.TimeoutException:
            raise self._fail(f"Wazuh API at {self.base_url} timed out") from None
        except httpx.TransportError as exc:
            detail = str(exc)
            hint = ""
            if "CERTIFICATE_VERIFY_FAILED" in detail or "certificate" in detail.lower():
                hint = " (TLS verification failed; use --ca-cert <file> or, for a lab, --insecure)"
            raise self._fail(f"cannot reach {self.base_url}: {detail}{hint}") from None
        try:
            body = response.json()
        except ValueError:
            body = {}
        if not isinstance(body, dict):
            body = {}
        if response.status_code == 401:
            raise self._fail("Wazuh API authentication failed (401)")
        if response.status_code >= 400:
            why = body.get("detail") or body.get("title") or body.get("message") or ""
            raise self._fail(
                f"Wazuh API error {response.status_code} on {method} {path}"
                + (f": {str(why)[:200]}" if why else "")
            )
        if body.get("error", 0) not in (0, None):
            data = body.get("data") if isinstance(body.get("data"), dict) else {}
            why = body.get("message") or data.get("message") or f"error {body.get('error')}"
            raise self._fail(f"Wazuh API error on {method} {path}: {str(why)[:200]}")
        return body

    def _authenticate(self) -> None:
        if self._token is not None:
            return
        body = self._send("POST", "/security/user/authenticate", auth=self._auth)
        token = (body.get("data") or {}).get("token")
        if not isinstance(token, str) or not token:
            raise self._fail("Wazuh API authentication returned no token")
        self._token = token

    def _headers(self) -> dict[str, str]:
        self._authenticate()
        return {"Authorization": f"Bearer {self._token}"}

    # --- calls --------------------------------------------------------------------------

    def info(self) -> dict[str, Any]:
        """`GET /`: title and api_version."""
        body = self._send("GET", "/", headers=self._headers())
        data = body.get("data")
        return data if isinstance(data, dict) else {}

    def logtest(
        self, line: str, log_format: str | None = None, location: str | None = None
    ) -> LogtestResult:
        """Run one line through `/logtest`, reusing the logtest session.

        `log_format` and `location` default to `syslog` and `synthlog`; a profile names others in
        `validation.wazuh` (Windows events: `eventchannel` and `EventChannel`).
        """
        payload: dict[str, Any] = {
            "event": line,
            "log_format": log_format or LOG_FORMAT,
            "location": location or LOCATION,
        }
        if self._session:
            payload["token"] = self._session
        body = self._send("PUT", "/logtest", headers=self._headers(), json=payload)
        data = body.get("data")
        data = data if isinstance(data, dict) else {}
        if isinstance(data.get("token"), str):
            self._session = data["token"]
        output = data.get("output")
        output = output if isinstance(output, dict) else {}
        decoder = output.get("decoder")
        decoder = decoder if isinstance(decoder, dict) else {}
        rule = output.get("rule")
        rule = rule if isinstance(rule, dict) else {}
        level = rule.get("level")
        rule_id = rule.get("id")
        fields = output.get("data")
        return LogtestResult(
            decoder=_text(decoder.get("name")),
            parent=_text(decoder.get("parent")),
            rule_id=_text(rule_id),
            rule_level=level if isinstance(level, int) else None,
            rule_description=_text(rule.get("description")),
            data=fields if isinstance(fields, dict) else None,
        )

    def rules(self, ids: list[str]) -> dict[str, dict[str, Any]]:
        """Rule definitions by ID (`GET /rules`); IDs the manager does not have are left out."""
        if not ids:
            return {}
        params = {"rule_ids": ",".join(ids), "limit": len(ids)}
        try:
            body = self._send("GET", "/rules", headers=self._headers(), params=params)
        except SendError as exc:
            if "No rule was returned" in str(exc):
                return {}
            raise
        items = (body.get("data") or {}).get("affected_items") or []
        return {str(r.get("id")): r for r in items if isinstance(r, dict)}

    def close(self) -> None:
        """Drop the logtest session (best effort) and close the connection."""
        try:
            if self._session and self._token:
                self._http.delete(
                    f"/logtest/sessions/{self._session}",
                    headers={"Authorization": f"Bearer {self._token}"},
                )
        except Exception:  # noqa: BLE001 - cleanup must never mask the real result
            pass
        finally:
            self._http.close()

    def __enter__(self) -> WazuhClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _text(value: Any) -> str | None:
    return str(value) if value not in (None, "") else None


def _context(ca_cert: str) -> ssl.SSLContext:
    try:
        return ssl.create_default_context(cafile=ca_cert)
    except (OSError, ssl.SSLError) as exc:
        raise InputError(f"cannot use --ca-cert {ca_cert}: {exc}", path=ca_cert) from None


def client_from_env(
    url: str, *, ca_cert: str | None = None, insecure: bool = False
) -> tuple[WazuhClient, list[str]]:
    """Check the arguments, read credentials from the environment, build a client.

    Returns the client and warnings to show. Raises InputError (exit 2) on bad input.
    """
    if ca_cert and insecure:
        raise InputError("--ca-cert and --insecure cannot be used together")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise InputError(f"invalid --wazuh '{_safe(url)}'; use https://host:55000")
    if parts.username or parts.password:
        raise InputError(
            f"--wazuh must not contain credentials; set {USER_ENV} and {PASSWORD_ENV} instead"
        )
    user, password = os.environ.get(USER_ENV), os.environ.get(PASSWORD_ENV)
    missing = [n for n, v in ((USER_ENV, user), (PASSWORD_ENV, password)) if not v]
    if missing:
        raise InputError("missing environment variable(s): " + ", ".join(missing))
    if ca_cert and not Path(ca_cert).is_file():
        raise InputError(f"--ca-cert file not found: {ca_cert}", path=ca_cert)
    warnings: list[str] = []
    if insecure:
        warnings.append("TLS certificate verification is disabled (--insecure)")
    if parts.scheme == "http":
        warnings.append("plain http: the API credentials are sent unencrypted")
    verify: bool | str = ca_cert if ca_cert else (not insecure)
    assert user is not None and password is not None
    return WazuhClient(url, user, password, verify=verify), warnings


def _safe(url: str) -> str:
    """The URL without any userinfo, for messages."""
    parts = urlsplit(url)
    return (
        url
        if "@" not in parts.netloc
        else url.replace(parts.netloc, parts.netloc.rsplit("@", 1)[1])
    )
