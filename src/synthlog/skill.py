"""File logic of `synthlog skill`: find the shipped skill, install it, print it.

The source of truth is `skills/synthlog/` at the repo root. The wheel carries a copy as
`synthlog/_skill` (hatch force-include), so an installed synthlog finds it there and a source
checkout (editable install) falls back to the repo folder.
"""

from __future__ import annotations

import json
import re
from importlib import resources
from pathlib import Path

from synthlog.errors import InputError, ValidationFailed

MARKER = ".synthlog-skill.json"
BEGIN = "<!-- synthlog:begin (managed by synthlog skill install; edits inside are replaced) -->"
END = "<!-- synthlog:end -->"
_BEGIN_RE = re.compile(r"<!-- synthlog:begin\b[^>]*-->")
_REFERENCES_NOTE = (
    "The references named below as `references/NAME.md` are printed by `synthlog skill show NAME`."
)


def skill_root() -> Path:
    """The folder holding SKILL.md: the packaged copy, else the repo's `skills/synthlog`."""
    try:
        packaged = Path(str(resources.files("synthlog") / "_skill"))
    except (ModuleNotFoundError, TypeError):  # pragma: no cover - synthlog itself is importable
        packaged = None
    if packaged is not None and (packaged / "SKILL.md").is_file():
        return packaged
    repo = Path(__file__).resolve().parents[2] / "skills" / "synthlog"
    if (repo / "SKILL.md").is_file():
        return repo
    raise InputError("the synthlog skill files are not found in this installation")


def shipped_files() -> dict[str, bytes]:
    """Relative POSIX path to content: SKILL.md and references/*.md."""
    root = skill_root()
    files = {"SKILL.md": (root / "SKILL.md").read_bytes()}
    for ref in sorted((root / "references").glob("*.md")):
        files[f"references/{ref.name}"] = ref.read_bytes()
    return files


def show_names() -> dict[str, str]:
    """Names for `skill show` (SKILL and each reference without `.md`) to relative paths."""
    names = {"SKILL": "SKILL.md"}
    for rel in shipped_files():
        if rel.startswith("references/"):
            names[Path(rel).stem] = rel
    return names


def read_marker(folder: Path) -> list[str] | None:
    """The files listed in the folder's marker; None when there is no usable marker."""
    try:
        data = json.loads((folder / MARKER).read_text(encoding="utf-8"))
        files = data["files"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
        return None
    return files


def _safe_relative(folder: Path, rel: str) -> Path | None:
    """The path inside `folder`, or None for an entry that would point outside it."""
    target = (folder / rel).resolve()
    if rel == MARKER or not target.is_relative_to(folder.resolve()):
        return None
    return target


def install_claude(
    folder: Path, files: dict[str, bytes], version: str, force: bool
) -> tuple[str, list[str]]:
    """Copy the skill into `folder`; returns (action, installed relative files)."""
    old = read_marker(folder) if folder.is_dir() else None
    if folder.exists() and not folder.is_dir():
        raise InputError(f"{folder} exists and is not a folder")
    if old is None and folder.is_dir() and any(folder.iterdir()) and not force:
        raise InputError(
            f"{folder} is not empty and was not installed by synthlog; "
            "use --force to install into it (other files are kept)"
        )
    changed = False
    for rel, content in files.items():
        target = folder / rel
        if not target.is_file() or target.read_bytes() != content:
            changed = True
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
    for rel in old or []:
        if rel in files:
            continue
        stale = _safe_relative(folder, rel)
        if stale is not None and stale.is_file():
            stale.unlink()
            changed = True
            parent = stale.parent
            while parent != folder.resolve() and not any(parent.iterdir()):
                parent.rmdir()
                parent = parent.parent
    listed = sorted(files)
    marker = {"synthlog_version": version, "files": listed}
    text = json.dumps(marker, indent=2) + "\n"
    marker_path = folder / MARKER
    if not marker_path.is_file() or marker_path.read_text(encoding="utf-8") != text:
        marker_path.write_text(text, encoding="utf-8")
    action = "installed" if old is None else "updated" if changed else "unchanged"
    return action, listed


def skill_body(skill_md: bytes) -> str:
    """SKILL.md without its YAML frontmatter, with `\\n` line ends."""
    text = skill_md.decode("utf-8").replace("\r\n", "\n")
    if text.startswith("---\n"):
        end = text.find("\n---\n", 4)
        if end != -1:
            text = text[end + 5 :]
    return text.strip("\n") + "\n"


def agents_section(skill_md: bytes, eol: str) -> str:
    """The managed block: begin marker, a note, the SKILL.md body, end marker."""
    lines = [BEGIN, "", _REFERENCES_NOTE, "", *skill_body(skill_md).rstrip("\n").split("\n")]
    lines += ["", END]
    return eol.join(lines)


def install_agents(path: Path, skill_md: bytes) -> str:
    """Add or replace the synthlog section of AGENTS.md; returns the action."""
    if path.exists() and not path.is_file():
        raise InputError(f"{path} exists and is not a file")
    if not path.exists():
        path.write_bytes((agents_section(skill_md, "\n") + "\n").encode("utf-8"))
        return "installed"
    try:
        old = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"{path} is not UTF-8 text") from exc
    first = old.find("\n")  # the first line end decides for the whole file
    eol = "\r\n" if first > 0 and old[first - 1] == "\r" else "\n"
    begins = list(_BEGIN_RE.finditer(old))
    ends = [m.start() for m in re.finditer(re.escape(END), old)]
    section = agents_section(skill_md, eol)
    if not begins and not ends:
        gap = "" if not old or old.endswith(eol + eol) else eol if old.endswith("\n") else eol * 2
        new = old + gap + section + eol
        action = "installed"
    elif len(begins) == 1 and len(ends) == 1 and begins[0].start() < ends[0]:
        new = old[: begins[0].start()] + section + old[ends[0] + len(END) :]
        action = "updated"
    else:
        raise ValidationFailed(
            f"{path} has unbalanced or duplicate synthlog markers "
            f"({len(begins)} begin, {len(ends)} end); fix them by hand, nothing was written",
            path=str(path),
        )
    if new == old:
        return "unchanged"
    path.write_bytes(new.encode("utf-8"))
    return action
