"""Validate a profile against a SIEM: the shape check, then Wazuh `/logtest`."""

from __future__ import annotations

from synthlog.config import load_config
from synthlog.errors import InputError, ValidationFailed
from synthlog.models.validation import ValidateResult, WazuhLine, WazuhResult
from synthlog.pipeline.fire import render_events
from synthlog.profiles.schema import KvBody
from synthlog.services import profiles
from synthlog.validate import shape
from synthlog.validate.parsers import envelope
from synthlog.validate.references import load_reference
from synthlog.validate.targets.wazuh import LogtestResult, WazuhClient, client_from_env

MAX_SAMPLES = 20
MAX_RENDERED = 20
_SHOW = 300


def _shorten(line: str) -> str:
    return line if len(line) <= _SHOW else line[: _SHOW - 3] + "..."


def _judge(line: WazuhLine, found: LogtestResult, accepted: list[str], rule: str | None) -> None:
    line.decoder, line.parent = found.decoder, found.parent
    line.matched = found.matched(accepted)
    line.rule_id, line.rule_level = found.rule_id, found.rule_level
    line.rule_description = found.rule_description
    problems = []
    if accepted and line.matched is None:
        got = found.decoder or "no decoder"
        if found.parent:
            got += f" (parent {found.parent})"
        want = accepted[0] if len(accepted) == 1 else "one of " + ", ".join(accepted)
        problems.append(f"expected decoder {want}, got {got}")
    if rule is not None and found.rule_id != rule:
        problems.append(f"expected rule {rule}, got {found.rule_id or 'none'}")
    line.problem = "; ".join(problems) or None
    line.ok = not problems


def _run(
    client: WazuhClient,
    samples: list[str],
    rendered: list[tuple[str, str]],
    decoders: list[str],
    rules: dict[str, str],
    result: WazuhResult,
) -> None:
    for i, raw in enumerate(samples, start=1):
        sent = envelope.split(raw).body
        line = WazuhLine(source="sample", index=i, line=_shorten(sent), ok=False)
        _judge(line, client.logtest(sent), decoders, None)
        result.lines.append(line)
    for i, (event_type, raw) in enumerate(rendered, start=1):
        sent = envelope.split(raw).body
        line = WazuhLine(
            source="rendered", index=i, event_type=event_type, line=_shorten(sent), ok=False
        )
        _judge(line, client.logtest(sent), decoders, rules.get(event_type))
        result.lines.append(line)


def validate_wazuh(
    target: str,
    url: str,
    *,
    ca_cert: str | None = None,
    insecure: bool = False,
    workspace: str | None = None,
    representation: str | None = None,
    events: int = shape.DEFAULT_EVENTS,
    mark: bool = False,
) -> ValidateResult:
    """Shape-check the profile, then send its samples and rendered lines to Wazuh `/logtest`.

    Samples are the profile's selected reference lines; rendered lines are the first events of
    the same seed-1 run the shape check uses. The PRI header is stripped from both. Raises
    InputError (2) for bad input, ValidationFailed (1) on any mismatch, SendError (3) when the
    API cannot be reached or refuses the credentials.
    """
    path, profile = profiles.load_target(target, workspace)
    expectation = profile.validation.get("wazuh")
    if expectation is None or not (expectation.decoders or expectation.rules):
        raise InputError(
            f"profile '{profile.id}' has no validation.wazuh decoder or rules to check",
            path="validation.wazuh",
        )
    client, warnings = client_from_env(url, ca_cert=ca_cert, insecure=insecure)
    try:
        result = shape.check_shape(
            profile,
            str(path),
            load_config().samples,
            representation=representation,
            events=events,
        )
        rep, fmt = shape.resolve_format(profile, representation)
        assert isinstance(fmt.body, KvBody)  # check_shape rejected other bodies
        reference = load_reference(profile, fmt.body, load_config().samples)
        samples = reference.raw[:MAX_SAMPLES]
        _, stream = render_events(
            profile,
            seed=shape.SEED,
            start=shape.START,
            interval=1.0,
            count=min(MAX_RENDERED, events),
            representation=rep,
        )
        rendered = [(e.event_type, e.line) for e in stream]
        rules = {k: str(v) for k, v in expectation.rules.items()}
        wazuh = WazuhResult(
            url=client.base_url,
            decoders=expectation.decoders,
            rules=rules,
            insecure=insecure,
            samples_sent=len(samples),
            rendered_sent=len(rendered),
        )
        result.warnings.extend(warnings)
        result.wazuh = wazuh
        wazuh.api_version = str(client.info().get("api_version") or "") or None
        _run(client, samples, rendered, expectation.decoders, rules, wazuh)
    finally:
        client.close()
    for x in wazuh.lines:
        if x.matched:
            wazuh.decoded_by[x.matched] = wazuh.decoded_by.get(x.matched, 0) + 1
    wazuh.samples_ok = sum(1 for x in wazuh.lines if x.source == "sample" and x.ok)
    wazuh.rendered_ok = sum(1 for x in wazuh.lines if x.source == "rendered" and x.ok)
    wazuh.passed = (
        wazuh.samples_ok == wazuh.samples_sent and wazuh.rendered_ok == wazuh.rendered_sent
    )
    if not wazuh.passed:
        result.passed = False
        bad = next(x for x in wazuh.lines if not x.ok)
        raise ValidationFailed(
            f"wazuh check failed: {wazuh.samples_sent - wazuh.samples_ok} sample and "
            f"{wazuh.rendered_sent - wazuh.rendered_ok} rendered line(s) did not match; first: "
            f"{bad.source} #{bad.index}: {bad.problem}",
            data=result.model_dump(mode="json"),
        )
    if mark and profile.status == "draft":
        result.marked = profiles.mark_validated(path)
    return result
