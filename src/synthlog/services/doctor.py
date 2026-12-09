"""`doctor`: check that the environment can do what synthlog needs."""

from __future__ import annotations

from pathlib import Path

from synthlog.config import load_config
from synthlog.errors import InputError, SendError, ValidationFailed
from synthlog.models.doctor import DoctorCheck, DoctorResult
from synthlog.models.identity import IdentityDevice
from synthlog.output.identity import is_local_address, setup_hints
from synthlog.pipeline.stream import SourcePlan, stream_devices
from synthlog.profiles import loader
from synthlog.services import environment as environment_service
from synthlog.services import stream as stream_service
from synthlog.validate.targets.wazuh import (
    PASSWORD_ENV,
    USER_ENV,
    client_from_env,
)
from synthlog.workspace.resolve import resolve

PROBE_LINE = "synthlog doctor test"


def _identity_devices(
    env: str | None, stream: str | None, seed: int | None, workspace_dir: Path
) -> list[IdentityDevice]:
    """Every device whose address `--identity bind` would need, by id (stream wins over env)."""
    found: dict[str, IdentityDevice] = {}
    source_ips = None
    if env is not None:
        environment = environment_service.load_environment(env, workspace_dir)
        source_ips = environment.source_ips()
        for device in environment.devices:
            if device.source_ip is not None:
                found[device.id] = IdentityDevice(
                    id=device.id,
                    hostname=device.hostname or device.id,
                    source_ip=device.source_ip,
                )
    if stream is not None:
        path = stream_service.find_stream(stream, workspace_dir)
        loaded = stream_service.load_stream(path)
        sources = []
        for source in loaded.sources:
            item = loader.get(source.profile, load_config().library, workspace_dir / "profiles")
            sources.append(
                SourcePlan(
                    label=source.profile,
                    profile=item.profile,
                    representation=item.profile.format.name,
                    weight=source.weight,
                    device_name=source.device,
                    source_ip=source.source_ip,
                )
            )
        chosen = seed if seed is not None else (loaded.seed if loaded.seed is not None else 1)
        for device in stream_devices(sources, chosen, source_ips).values():
            found[device.id] = IdentityDevice(
                id=device.id, hostname=device.hostname, source_ip=device.source_ip
            )
    return list(found.values())


def check_identity(
    result: DoctorResult,
    env: str | None,
    stream: str | None,
    seed: int | None,
    workspace: str | None,
) -> bool:
    """Fill `result` with the source addresses `--identity bind` needs. True when all are local."""
    if env is None and stream is None:
        raise InputError("--identity needs --env <file> and/or --stream <name|path>")
    workspace_dir = Path(resolve(workspace).path)
    devices = _identity_devices(env, stream, seed, workspace_dir)
    if not devices:
        raise InputError("no device with a source_ip found in the given --env/--stream")
    rows = [d.model_copy(update={"local": is_local_address(d.source_ip)}) for d in devices]
    result.identity = rows
    missing = sorted({d.source_ip for d in rows if not d.local})
    if missing:
        result.hints = setup_hints(missing)
        result.checks.append(
            DoctorCheck(
                name="identity",
                ok=False,
                detail=f"{len(missing)} of {len({d.source_ip for d in rows})} source address(es) "
                f"are not on this machine: {', '.join(missing)}",
            )
        )
        return False
    result.checks.append(
        DoctorCheck(
            name="identity",
            ok=True,
            detail=f"all {len({d.source_ip for d in rows})} source address(es) are on this machine",
        )
    )
    return True


def _finish(result: DoctorResult, identity_ok: bool) -> DoctorResult:
    if not identity_ok:
        raise ValidationFailed(
            next(c.detail for c in result.checks if c.name == "identity"),
            data=result.model_dump(mode="json"),
        )
    return result


def doctor(
    wazuh: str | None = None,
    *,
    ca_cert: str | None = None,
    insecure: bool = False,
    identity: bool = False,
    env: str | None = None,
    stream: str | None = None,
    seed: int | None = None,
    workspace: str | None = None,
) -> DoctorResult:
    """Run the checks asked for.

    `identity` lists the source address of every device in `env` and/or `stream` and whether
    this machine has it (exit 1 when not). Raises InputError (2) when credentials are missing,
    SendError (3) when the Wazuh API fails; both carry the checks so far as `data`.
    """
    result = DoctorResult(passed=True)
    identity_ok = True
    if identity:
        identity_ok = check_identity(result, env, stream, seed, workspace)
        result.passed = identity_ok
    elif env is not None or stream is not None:
        raise InputError("--env and --stream are for --identity")
    if wazuh is None:
        if not identity:
            result.checks.append(
                DoctorCheck(
                    name="nothing",
                    ok=True,
                    detail="nothing to check; pass --wazuh <url> or --identity --env <file>",
                )
            )
        return _finish(result, identity_ok)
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
    return _finish(result, identity_ok)
