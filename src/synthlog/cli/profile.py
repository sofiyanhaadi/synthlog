"""`synthlog profile` commands."""

from __future__ import annotations

import json
import sys

import typer

from synthlog.cli.output import render_error_text, run_service
from synthlog.errors import InputError, SynthlogError
from synthlog.models.profiles import (
    ApprovePreview,
    ApproveResult,
    ProfileDetail,
    ProfileList,
    ScaffoldResult,
)
from synthlog.models.validation import ValidateResult
from synthlog.services import profiles as service
from synthlog.services import validate as validate_service

profile_app = typer.Typer(
    help="Inspect, validate, scaffold and approve vendor profiles.", no_args_is_help=True
)

_JSON = typer.Option(False, "--json", help="Emit a JSON document on stdout.")


def _list_text(result: ProfileList) -> str:
    lines = [f"library: {result.library}"]
    if result.workspace:
        lines.append(f"workspace overrides: {result.workspace}")
    if not result.profiles:
        lines.append("no profiles")
    width = max((len(p.id) for p in result.profiles), default=0)
    notes = {
        "modified": "  CHANGED SINCE APPROVAL: re-validate and approve again",
        "unhashed": "  approved without a content hash: approve again to record one",
    }
    for p in result.profiles:
        line = f"{p.id:<{width}}  {p.status:<9}  r{p.revision}  {p.source}"
        lines.append(line + notes.get(p.approval or "", ""))
    for bad in result.invalid:
        where = f" (at {bad.field})" if bad.field else ""
        lines.append(f"invalid: {bad.path}: {bad.message}{where}")
    return "\n".join(lines)


def _show_text(result: ProfileDetail) -> str:
    s = result.summary
    head = f"{s.id}  {s.status}  r{s.revision}  {s.source}  {s.path}"
    return head + "\n" + json.dumps(result.profile, indent=2)


@profile_app.command("list")
def list_(
    ctx: typer.Context,
    status: str | None = typer.Option(None, "--status", help="draft, validated or approved."),
    as_json: bool = _JSON,
) -> None:
    """List library profiles, plus overrides of the selected workspace."""
    ws = (ctx.obj or {}).get("workspace")
    run_service(lambda: service.list_profiles(ws, status), as_json=as_json, text=_list_text)


@profile_app.command("show")
def show(
    ctx: typer.Context,
    profile_id: str = typer.Argument(..., help="Profile id, e.g. fortinet.fortigate.utm_ips."),
    as_json: bool = _JSON,
) -> None:
    """Show one profile as loaded (workspace override wins over the library)."""
    ws = (ctx.obj or {}).get("workspace")
    run_service(lambda: service.show(profile_id, ws), as_json=as_json, text=_show_text)


def _needs_wazuh() -> ValidateResult:
    raise InputError("--ca-cert and --insecure only apply together with --wazuh")


def _issue_lines(data: dict) -> list[str]:
    lines = []
    for issue in data.get("issues", []):
        times = f" (x{issue['count']})" if issue["count"] > 1 else ""
        lines.append(f"{issue['kind']}: {issue['message']}{times}")
        if issue.get("rendered_example"):
            lines.append(f"    rendered: {issue['rendered_example']}")
        if issue.get("sample_example"):
            lines.append(f"    sample:   {issue['sample_example']}")
    lines += [f"warning: {w}" for w in data.get("warnings", [])]
    return lines


def _wazuh_lines(data: dict) -> list[str]:
    wz = data.get("wazuh")
    if not wz:
        return []
    api = f" (api {wz['api_version']})" if wz.get("api_version") else ""
    decoders = wz.get("decoders") or []
    want = " or ".join(decoders) or "the expected rules"
    verb = "decoded as" if wz["passed"] else "matched"
    lines = [
        f"wazuh: {wz['samples_ok']}/{wz['samples_sent']} samples and "
        f"{wz['rendered_ok']}/{wz['rendered_sent']} rendered {verb} {want}{api}"
    ]
    if len(decoders) > 1 and wz.get("decoded_by"):
        lines.append(
            "  by decoder: " + ", ".join(f"{k} {v}" for k, v in sorted(wz["decoded_by"].items()))
        )
    if wz.get("fields"):
        lines.append("  decoded fields required: " + ", ".join(wz["fields"]))
    for item in wz["lines"]:
        if not item["ok"]:
            kind = item["source"] + (f" ({item['event_type']})" if item.get("event_type") else "")
            lines.append(f"  {kind} #{item['index']}: {item['problem']}")
            lines.append(f"    line: {item['line']}")
    if wz.get("rules_check") == "definition":
        lines.append(
            "  rules checked against their definitions (GET /rules), not fired by /logtest:"
        )
        for c in wz.get("rule_checks") or []:
            mark = "ok" if c["ok"] else "FAIL"
            level = f" level {c['level']}" if c.get("level") is not None else ""
            text = f"    {c['key']} -> {c['rule_id']}{level}: {mark}"
            if c.get("description"):
                text += f" ({c['description']})"
            if c.get("chain"):
                text += " via " + " < ".join(c["chain"])
            if c.get("problem"):
                text += f"; {c['problem']}"
            lines.append(text)
            if c.get("unchecked"):
                lines.append("      not checked: " + ", ".join(c["unchecked"]))
    return lines


def _validate_text(result: ValidateResult) -> str:
    lines = _issue_lines(result.model_dump())
    lines += _wazuh_lines(result.model_dump())
    if result.marked:
        lines.append("marked: status draft -> validated")
    lines.append("passed")
    return "\n".join(lines)


def _validate_error(exc: SynthlogError) -> str:
    if exc.data is None:
        return render_error_text(exc)
    suffix = f" (at {exc.path})" if exc.path else ""
    return "\n".join(
        [*_issue_lines(exc.data), *_wazuh_lines(exc.data), f"failed: {exc.message}{suffix}"]
    )


@profile_app.command("validate")
def validate(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="Profile id or path to a profile YAML file."),
    representation: str | None = typer.Option(
        None, "--representation", help="Representation to check (default: the main format)."
    ),
    events: int = typer.Option(200, "--events", help="How many events to render and check."),
    mark: bool = typer.Option(
        False, "--mark", help="On success, change 'status: draft' to 'status: validated'."
    ),
    wazuh: str | None = typer.Option(
        None,
        "--wazuh",
        help="Also run samples and rendered lines through this Wazuh API's /logtest "
        "(credentials: WAZUH_API_USER and WAZUH_API_PASSWORD).",
    ),
    ca_cert: str | None = typer.Option(
        None, "--ca-cert", help="CA certificate file to trust for the Wazuh API."
    ),
    insecure: bool = typer.Option(
        False, "--insecure", help="Do not verify the Wazuh API certificate (lab only)."
    ),
    as_json: bool = _JSON,
) -> None:
    """Check rendered lines against the profile's reference samples; --wazuh adds a SIEM check."""
    ws = (ctx.obj or {}).get("workspace")
    if wazuh is None and (ca_cert or insecure):
        run_service(_needs_wazuh, as_json=as_json)
        return

    def call() -> ValidateResult:
        if wazuh is None:
            return service.validate(target, ws, representation, events, mark)
        return validate_service.validate_wazuh(
            target,
            wazuh,
            ca_cert=ca_cert,
            insecure=insecure,
            workspace=ws,
            representation=representation,
            events=events,
            mark=mark,
        )

    run_service(
        call,
        as_json=as_json,
        text=_validate_text,
        error_text=_validate_error,
    )


def _scaffold_text(result: ScaffoldResult) -> str:
    lines = [f"draft: {result.path}", f"scope: {result.scope}"]
    for use in result.samples:
        lines.append(
            f"read: {use.ref}: {use.lines} line(s), {use.selected} selected, "
            f"{use.unparsed} unparsed"
        )
    lines.append(f"fields: {result.fields}  envelope: {result.envelope}")
    if result.single_line_fields:
        lines.append("seen in one line only: " + ", ".join(result.single_line_fields))
    if result.distinct_fields:
        lines.append(
            "all values distinct (need a real source): " + ", ".join(result.distinct_fields)
        )
    lines += [f"warning: {w}" for w in result.warnings]
    return "\n".join(lines)


_SAMPLES = typer.Argument(
    ...,
    help="Sample refs (elastic-integrations@<commit>:<path>, synthlog:samples/...) "
    "or files under the repo samples/ folder.",
)
_SELECT = typer.Option(
    [], "--select", help="key=value; keep only sample lines with this value (repeatable)."
)


@profile_app.command("scaffold")
def scaffold(
    ctx: typer.Context,
    samples: list[str] = _SAMPLES,
    profile_id: str = typer.Option(..., "--id", help="vendor.product.log_type."),
    select: list[str] = _SELECT,
    vendor: str | None = typer.Option(None, "--vendor", help="Vendor name (default: from id)."),
    product: str | None = typer.Option(None, "--product", help="Product name (default: from id)."),
    log_type: str | None = typer.Option(None, "--log-type", help="Log type (default: from id)."),
    version_ref: str | None = typer.Option(
        None, "--version-ref", help="Product version the samples come from (noted in the draft)."
    ),
    override: bool = typer.Option(
        False, "--override", help="Write to the active workspace's profiles/ instead of _drafts/."
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing draft."),
    as_json: bool = _JSON,
) -> None:
    """Write a draft profile from samples: KV, CSV, JSON or Winlogbeat (envelope, fields, types)."""
    ws = (ctx.obj or {}).get("workspace")
    run_service(
        lambda: service.scaffold(
            samples,
            profile_id,
            select=select,
            vendor=vendor,
            product=product,
            log_type=log_type,
            version_ref=version_ref,
            override=override,
            force=force,
            workspace=ws,
        ),
        as_json=as_json,
        scoped=override,
        workspace=ws,
        text=_scaffold_text,
    )


def _interactive() -> bool:
    """True only when a person is at the terminal (tests replace this)."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def _refuse_non_interactive() -> ApprovePreview:
    raise InputError("profile approve must be run by a person in an interactive terminal")


def _preview_text(result: ApprovePreview) -> str:
    s, c = result.summary, result.check
    lines = [f"profile: {s.id}  revision {s.revision}  status {s.status}", f"path: {s.path}"]
    for use in c.samples:
        lines.append(f"sample: {use.ref}: {use.selected} of {use.lines} line(s) selected")
    lines.append(f"shape check just now: passed, {c.events} events, {len(c.issues)} issue(s)")
    lines += [f"warning: {w}" for w in c.warnings]
    return "\n".join(lines)


def _approve_text(result: ApproveResult) -> str:
    lines = [f"approved: {result.id} r{result.revision} by {result.reviewer} on {result.date}"]
    if result.old_path != result.new_path:
        lines.append(f"moved: {result.old_path} -> {result.new_path}")
    else:
        lines.append(f"path: {result.new_path}")
    return "\n".join(lines)


@profile_app.command("approve")
def approve(
    ctx: typer.Context,
    profile_id: str = typer.Argument(..., help="Profile id of a validated profile."),
) -> None:
    """Approve a validated profile after review. Interactive terminals only."""
    ws = (ctx.obj or {}).get("workspace")
    if not _interactive():
        run_service(_refuse_non_interactive, as_json=False)
        return
    run_service(lambda: service.approve_preview(profile_id, ws), as_json=False, text=_preview_text)
    typer.echo(
        "The reviewer name is written into the profile file and is public once the file is "
        "published; a handle or pseudonym is fine."
    )
    reviewer = typer.prompt("Reviewer name")
    if not typer.confirm(f"Approve {profile_id}?"):
        typer.echo("aborted")
        raise typer.Exit(1)
    run_service(
        lambda: service.approve(profile_id, reviewer, ws), as_json=False, text=_approve_text
    )
