"""`doctor`: check that the environment can do what synthlog needs."""

from __future__ import annotations

from synthlog.errors import InputError, SendError
from synthlog.models.doctor import DoctorCheck, DoctorResult
from synthlog.validate.targets.wazuh import (
    PASSWORD_ENV,
    USER_ENV,
    client_from_env,
)

PROBE_LINE = "synthlog doctor test"


def doctor(
    wazuh: str | None = None, *, ca_cert: str | None = None, insecure: bool = False
) -> DoctorResult:
    """Run the checks asked for. Identity checks arrive with a later task.

    Raises InputError (2) when credentials are missing, SendError (3) when the Wazuh API
    fails; both carry the checks so far as `data`.
    """
    result = DoctorResult(passed=True)
    if wazuh is None:
        result.checks.append(
            DoctorCheck(name="nothing", ok=True, detail="nothing to check yet; pass --wazuh <url>")
        )
        return result
    try:
        client, result.warnings = client_from_env(wazuh, ca_cert=ca_cert, insecure=insecure)
    except InputError as exc:
        if "environment variable" not in exc.message:
            raise
        result.passed = False
        result.checks.append(DoctorCheck(name="credentials", ok=False, detail=exc.message))
        raise InputError(exc.message, data=result.model_dump(mode="json")) from None
    result.checks.append(
        DoctorCheck(name="credentials", ok=True, detail=f"{USER_ENV} and {PASSWORD_ENV} are set")
    )
    try:
        try:
            info = client.info()
        except SendError as exc:
            result.checks.append(DoctorCheck(name="api", ok=False, detail=exc.message))
            raise
        version = info.get("api_version") or "unknown"
        result.checks.append(
            DoctorCheck(name="api", ok=True, detail=f"reachable and authenticated (api {version})")
        )
        try:
            client.logtest(PROBE_LINE)
        except SendError as exc:
            result.checks.append(DoctorCheck(name="logtest", ok=False, detail=exc.message))
            raise
        result.checks.append(DoctorCheck(name="logtest", ok=True, detail="/logtest answered"))
    except SendError as exc:
        result.passed = False
        raise SendError(exc.message, data=result.model_dump(mode="json")) from None
    finally:
        client.close()
    return result
