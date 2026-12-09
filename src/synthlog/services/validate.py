"""Validate a profile against a SIEM: the shape check, then Wazuh `/logtest`."""

from __future__ import annotations

import re
from dataclasses import dataclass

from synthlog.config import load_config
from synthlog.errors import InputError, ValidationFailed
from synthlog.models.validation import RuleCheck, ValidateResult, WazuhLine, WazuhResult
from synthlog.pipeline.fire import render_events
from synthlog.profiles.schema import SiemExpectation
from synthlog.services import profiles
from synthlog.validate import shape
from synthlog.validate.parsers import envelope
from synthlog.validate.references import Body, LineError, load_reference, parse_line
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
        got_rule = found.rule_id or "none"
        if found.rule_description:
            got_rule += f" ({found.rule_description})"
        problems.append(f"expected rule {rule}, got {got_rule}; decoder {found.decoder or 'none'}")
    line.problem = "; ".join(problems) or None
    line.ok = not problems


def _event_id(raw: str, body: Body) -> str:
    """Event ID of a Windows event line, '' for any other line or one that does not parse."""
    try:
        return shape.event_id(parse_line(raw, body))
    except LineError:
        return ""


def _rule_for(rules: dict[str, str], event_type: str | None, event_id: str) -> str | None:
    """The expected rule: by event type first, then by event ID."""
    return rules.get(event_type or "") or rules.get(event_id) if rules else None


def _check_fields(line: WazuhLine, found: LogtestResult, fields: list[str]) -> None:
    missing = [f for f in fields if not found.has_field(f)]
    if missing:
        problem = "not decoded: " + ", ".join(missing)
        line.problem = f"{line.problem}; {problem}" if line.problem else problem
        line.ok = False


@dataclass
class _Sent:
    """One line sent to /logtest, kept for the rule-definition check."""

    key_type: str | None
    event_id: str
    found: LogtestResult


def _run(
    client: WazuhClient,
    samples: list[str],
    rendered: list[tuple[str, str]],
    expectation: SiemExpectation,
    rules: dict[str, str],
    body: Body,
    result: WazuhResult,
) -> list[_Sent]:
    decoders = expectation.decoders
    by_line = rules if expectation.rules_check == "logtest" else {}
    where = {"log_format": expectation.log_format, "location": expectation.location}
    sent_lines: list[_Sent] = []
    todo = [("sample", None, raw) for raw in samples] + [
        ("rendered", event_type, raw) for event_type, raw in rendered
    ]
    counters = {"sample": 0, "rendered": 0}
    for source, event_type, raw in todo:
        counters[source] += 1
        sent = envelope.strip_pri(raw)
        line = WazuhLine(
            source=source,
            index=counters[source],
            event_type=event_type,
            line=_shorten(sent),
            ok=False,
        )
        eid = _event_id(raw, body)
        rule = _rule_for(by_line, event_type, eid) if source == "rendered" else by_line.get(eid)
        found = client.logtest(sent, **where)
        _judge(line, found, decoders, rule)
        _check_fields(line, found, expectation.fields)
        result.lines.append(line)
        sent_lines.append(_Sent(event_type, eid, found))
    return sent_lines


# --- rules checked against their definitions -------------------------------------------------

_OS_CLASSES = {
    ".": ".",
    "p": r"[!-/:-@\[-`{-~]",
    "s": r"\s",
    "S": r"\S",
    "d": r"\d",
    "D": r"\D",
    "w": r"[\w@-]",
    "W": r"[^\w@-]",
    "t": r"\t",
    "$": r"\$",
    "(": r"\(",
    ")": r"\)",
    "\\": r"\\",
    "|": r"\|",
    "<": "<",
    ">": ">",
}


def _os_regex(pattern: str) -> re.Pattern[str]:
    """Python regex for a Wazuh OS_Regex pattern (the classes rules use on fields)."""
    out, i = [], 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            out.append(_OS_CLASSES.get(pattern[i + 1], re.escape(pattern[i + 1])))
            i += 2
            continue
        out.append(ch if ch in "^$|+*()" else re.escape(ch))
        i += 1
    return re.compile("".join(out))


def _field_conditions(details: dict) -> list[tuple[str, re.Pattern[str], bool, str]]:
    """`(field, regex, negate, pattern)` for each field condition of a rule definition."""
    conditions = []
    for name, spec in details.items():
        if not isinstance(spec, dict) or "pattern" not in spec or "." not in name:
            continue
        pattern = str(spec["pattern"])
        try:
            regex = re.compile(pattern) if spec.get("type") == "pcre2" else _os_regex(pattern)
        except re.error:
            continue
        conditions.append((name, regex, spec.get("negate") == "yes", pattern))
    return conditions


def _value(data: dict | None, path: str) -> str | None:
    node: object = data
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node if isinstance(node, str) else None


MAX_CHAIN = 10  # deepest if_sid chain followed
# details keys that are not conditions /logtest data could tell (or no condition at all)
_NOT_CONDITIONS = {"if_sid", "noalert", "options", "maxsize", "ignore", "mitre"}


def _parents(definition: dict) -> list[str]:
    """The `if_sid` parent rule IDs of a rule definition (comma or space separated)."""
    raw = (definition.get("details") or {}).get("if_sid")
    return [p for p in re.split(r"[,\s]+", str(raw)) if p] if raw is not None else []


def _unchecked(definition: dict) -> list[str]:
    """Conditions of a rule that are not tested: decoded_as, if_group, frequency, match, ..."""
    details = definition.get("details") or {}
    fields = {name for name, *_ in _field_conditions(details)}
    return sorted(k for k in details if k not in fields and k not in _NOT_CONDITIONS)


def _fetch_ancestors(
    client: WazuhClient, definitions: dict[str, dict], asked: set[str], roots: list[str]
) -> None:
    """Fetch the `if_sid` parents of `roots` and of their parents, a batch per level."""
    level = roots
    for _ in range(MAX_CHAIN):
        wanted = sorted(
            {p for r in level if r in definitions for p in _parents(definitions[r])} - asked
        )
        if not wanted:
            return
        asked.update(wanted)
        definitions.update(client.rules(wanted))
        level = wanted


def _condition_failures(
    definition: dict, lines: list[_Sent], rule_id: str | None = None
) -> list[str]:
    """What fails among the field conditions of `definition` for the sent `lines`.

    Own rule (no `rule_id`): `<field> '<value>' fails condition`. An ancestor (`rule_id` given):
    `<id>: <field> '<value>' !~ <pattern>`.
    """
    failed = []
    for name, regex, negate, pattern in _field_conditions(definition.get("details") or {}):
        for s in lines:
            value = _value(s.found.data, name)
            hit = value is not None and regex.search(value) is not None
            if hit != negate:
                continue
            shown = "missing" if value is None else repr(value[:60])
            if rule_id is None:
                failed.append(
                    f"{name} {shown} {'matches' if negate else 'fails'} "
                    f"{'negated ' if negate else ''}condition"
                )
            else:
                failed.append(f"{rule_id}: {name} {shown} {'~' if negate else '!~'} {pattern}")
            break
    return failed


def _walk(
    rule_id: str,
    definitions: dict[str, dict],
    lines: list[_Sent],
    path: tuple[str, ...],
) -> tuple[list[str] | None, list[str], list[str]]:
    """Check the ancestors of `rule_id`: `(chain, problems, unchecked)`.

    `chain` lists the parents from the nearest to the root along the first branch that holds
    (`[]` for a rule without `if_sid`), None when no branch holds; `problems` then say why each
    branch failed (parents are OR). `unchecked` names the conditions skipped on that branch.
    """
    parents = _parents(definitions[rule_id])
    if not parents:
        return [], [], []
    problems: list[str] = []
    for parent in parents:
        if parent in path:
            problems.append(f"{parent}: if_sid cycle ({' < '.join((*path, parent))})")
            continue
        if len(path) >= MAX_CHAIN:
            problems.append(f"{parent}: if_sid chain longer than {MAX_CHAIN}")
            continue
        definition = definitions.get(parent)
        if definition is None:
            problems.append(f"{parent}: parent rule (if_sid of {rule_id}) not found on the manager")
            continue
        failed = _condition_failures(definition, lines, parent)
        if failed:
            problems.extend(failed)
            continue
        chain, deeper, skipped = _walk(parent, definitions, lines, (*path, parent))
        if chain is None:
            problems.extend(deeper)
            continue
        notes = [f"{parent} {k}" for k in _unchecked(definition)]
        return [parent, *chain], [], notes + skipped
    return None, problems, []


def _check_definitions(
    client: WazuhClient, rules: dict[str, str], sent: list[_Sent], result: WazuhResult
) -> None:
    """Check each expected rule against its definition and the fields Wazuh decoded.

    A rule passes when the manager has it, every field condition it states holds for every sent
    line of its event type or event ID, and one of its `if_sid` parents passes the same way up
    to the root (parents are OR). `decoded_as`, `if_group`, `if_matched_sid`, frequency and other
    conditions /logtest data cannot tell are not checked; they are listed in `notes`.
    """
    ids = sorted(set(rules.values()))
    definitions = client.rules(ids)
    asked = set(ids)
    _fetch_ancestors(client, definitions, asked, ids)
    for key, rule_id in rules.items():
        check = RuleCheck(key=key, rule_id=rule_id, ok=False)
        result.rule_checks.append(check)
        definition = definitions.get(rule_id)
        if definition is None:
            check.problem = "rule not found on the manager"
            continue
        check.level = definition.get("level") if isinstance(definition.get("level"), int) else None
        check.description = definition.get("description")
        lines = [s for s in sent if key in (s.key_type, s.event_id)]
        if not lines:
            check.problem = "no sent line has this event type or event ID"
            continue
        failed = _condition_failures(definition, lines)
        if failed:
            check.problem = "; ".join(failed)
            continue
        chain, problems, skipped = _walk(rule_id, definitions, lines, (rule_id,))
        if chain is None:
            check.problem = "; ".join(problems)
            continue
        check.ok = True
        check.chain = chain
        check.unchecked = [f"{rule_id} {k}" for k in _unchecked(definition)] + skipped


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
    the same seed-1 run the shape check uses. The PRI is stripped from both, as a syslog
    receiver does; an RFC 3164 header stays. Raises InputError (2) for bad input,
    ValidationFailed (1) on any mismatch, SendError (3) when the API cannot be reached or
    refuses the credentials.
    """
    path, profile = profiles.load_target(target, workspace)
    expectation = profile.validation.get("wazuh")
    if expectation is None or not (expectation.decoders or expectation.rules):
        raise InputError(
            f"profile '{profile.id}' has no validation.wazuh decoder or rules to check",
            path="validation.wazuh",
        )
    representation = representation or expectation.representation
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
        reference = load_reference(profile, fmt.body, load_config().samples, fmt.samples or None)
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
            rules_check=expectation.rules_check,
            fields=list(expectation.fields),
            decoders=expectation.decoders,
            rules=rules,
            insecure=insecure,
            samples_sent=len(samples),
            rendered_sent=len(rendered),
        )
        result.warnings.extend(warnings)
        result.wazuh = wazuh
        wazuh.api_version = str(client.info().get("api_version") or "") or None
        sent = _run(client, samples, rendered, expectation, rules, fmt.body, wazuh)
        if expectation.rules_check == "definition":
            _check_definitions(client, rules, sent, wazuh)
    finally:
        client.close()
    for x in wazuh.lines:
        if x.matched:
            wazuh.decoded_by[x.matched] = wazuh.decoded_by.get(x.matched, 0) + 1
    wazuh.samples_ok = sum(1 for x in wazuh.lines if x.source == "sample" and x.ok)
    wazuh.rendered_ok = sum(1 for x in wazuh.lines if x.source == "rendered" and x.ok)
    rules_ok = all(c.ok for c in wazuh.rule_checks)
    wazuh.passed = (
        wazuh.samples_ok == wazuh.samples_sent
        and wazuh.rendered_ok == wazuh.rendered_sent
        and rules_ok
    )
    if not wazuh.passed:
        result.passed = False
        bad = next((x for x in wazuh.lines if not x.ok), None)
        if bad is not None:
            first = f"{bad.source} #{bad.index}: {bad.problem}"
        else:
            rc = next(c for c in wazuh.rule_checks if not c.ok)
            first = f"rule {rc.rule_id} for {rc.key}: {rc.problem}"
        failed_rules = sum(1 for c in wazuh.rule_checks if not c.ok)
        raise ValidationFailed(
            f"wazuh check failed: {wazuh.samples_sent - wazuh.samples_ok} sample and "
            f"{wazuh.rendered_sent - wazuh.rendered_ok} rendered line(s) did not match, "
            f"{failed_rules} rule definition(s) did not fit; first: {first}",
            data=result.model_dump(mode="json"),
        )
    if mark and profile.status == "draft":
        result.marked = profiles.mark_validated(path)
    return result
