"""`synthlog skill` commands."""

from __future__ import annotations

import typer

from synthlog.cli.output import run_service
from synthlog.models.skill import SkillInstall
from synthlog.services import skill as service

skill_app = typer.Typer(
    help="Install the synthlog agent skill, or print its files (library only: no workspace "
    "is used).",
    no_args_is_help=True,
)

_JSON = typer.Option(False, "--json", help="Emit a JSON document on stdout.")


def _install_text(result: SkillInstall) -> str:
    return "\n".join(
        [
            f"{result.action}: {result.path}",
            f"target: {result.target}",
            *[f"  {name}" for name in result.files],
        ]
    )


@skill_app.command("install")
def install(
    target: str = typer.Option(
        "claude",
        "--target",
        help="claude: .claude/skills/synthlog/ for Claude Code. agents: a managed section in "
        "AGENTS.md for Codex and other agents.",
    ),
    global_: bool = typer.Option(
        False, "--global", help="claude only: install under your home folder (~/.claude/skills/)."
    ),
    path: str | None = typer.Option(
        None, "--path", metavar="DIR", help="Install under this folder instead of the current one."
    ),
    force: bool = typer.Option(
        False, "--force", help="claude only: install into a non-empty folder synthlog did not make."
    ),
    as_json: bool = _JSON,
) -> None:
    """Install the skill (or update it in place) and say what changed.

    Installing again updates the files, removes files an older version shipped, and never
    touches other files. For AGENTS.md only the part between the synthlog markers is replaced.
    """
    run_service(
        lambda: service.install(target, global_=global_, path=path, force=force),
        as_json=as_json,
        text=_install_text,
    )


@skill_app.command("show")
def show(
    name: str = typer.Argument(
        "SKILL",
        help="SKILL (default) or a reference: mode1, mode2, profiles, ips-signatures.",
    ),
    as_json: bool = _JSON,
) -> None:
    """Print SKILL.md or one of its reference files."""
    run_service(
        lambda: service.show(name),
        as_json=as_json,
        text=lambda r: r.content.rstrip("\n"),
    )
