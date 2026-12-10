"""`synthlog skill install|show` and the check that the skill text names real commands."""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from synthlog import skill as skill_files
from synthlog.cli.main import app

runner = CliRunner()
ROOT = Path(__file__).parents[2]
SKILL_DIR = ROOT / "skills" / "synthlog"
BEGIN = skill_files.BEGIN
END = skill_files.END


@pytest.fixture
def home(tmp_path, monkeypatch) -> Path:
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    return folder


@pytest.fixture
def cwd(tmp_path, monkeypatch) -> Path:
    folder = tmp_path / "project"
    folder.mkdir()
    monkeypatch.chdir(folder)
    return folder


def invoke(*args: str):
    return runner.invoke(app, ["skill", *args])


def data_of(result) -> dict:
    assert result.exit_code == 0, result.output
    return json.loads(result.output)["data"]


# --- claude target ---------------------------------------------------------------------------


def test_install_claude_into_the_current_folder(cwd, home):
    data = data_of(invoke("install", "--json"))
    dest = cwd / ".claude" / "skills" / "synthlog"
    assert data["target"] == "claude" and data["action"] == "installed"
    assert Path(data["path"]) == dest
    assert (dest / "SKILL.md").read_bytes() == (SKILL_DIR / "SKILL.md").read_bytes()
    for ref in (SKILL_DIR / "references").glob("*.md"):
        assert (dest / "references" / ref.name).read_bytes() == ref.read_bytes()
    marker = json.loads((dest / ".synthlog-skill.json").read_text(encoding="utf-8"))
    assert marker["files"] == data["files"] and "SKILL.md" in marker["files"]
    assert marker["synthlog_version"]
    assert not (home / ".claude").exists()


def test_install_claude_global_goes_to_home(cwd, home):
    data = data_of(invoke("install", "--target", "claude", "--global", "--json"))
    assert Path(data["path"]) == home / ".claude" / "skills" / "synthlog"
    assert (home / ".claude" / "skills" / "synthlog" / "SKILL.md").is_file()
    assert not (cwd / ".claude").exists()


def test_install_claude_with_path(cwd, home, tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    data = data_of(invoke("install", "--path", str(target), "--json"))
    assert Path(data["path"]) == target / ".claude" / "skills" / "synthlog"
    assert invoke("install", "--path", str(tmp_path / "missing")).exit_code == 2
    assert invoke("install", "--global", "--path", str(target)).exit_code == 2


def test_reinstall_is_unchanged_then_updated_without_duplicates(cwd, home):
    first = data_of(invoke("install", "--json"))
    dest = Path(first["path"])
    assert data_of(invoke("install", "--json"))["action"] == "unchanged"
    (dest / "references" / "mode1.md").write_text("edited by hand\n", encoding="utf-8")
    again = data_of(invoke("install", "--json"))
    assert again["action"] == "updated"
    assert (dest / "references" / "mode1.md").read_bytes() == (
        SKILL_DIR / "references" / "mode1.md"
    ).read_bytes()
    assert again["files"] == first["files"] and len(set(again["files"])) == len(again["files"])
    on_disk = sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file())
    assert on_disk == sorted([*first["files"], ".synthlog-skill.json"])


def test_stale_file_from_the_old_marker_is_removed_and_foreign_files_stay(cwd, home):
    dest = Path(data_of(invoke("install", "--json"))["path"])
    old = dest / "references" / "gone.md"
    old.write_text("shipped by an older version\n", encoding="utf-8")
    foreign = dest / "notes.txt"
    foreign.write_text("mine\n", encoding="utf-8")
    marker_path = dest / ".synthlog-skill.json"
    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    marker["files"].append("references/gone.md")
    marker["files"].append("../outside.txt")  # never followed outside the folder
    marker_path.write_text(json.dumps(marker), encoding="utf-8")
    outside = dest.parent / "outside.txt"
    outside.write_text("keep\n", encoding="utf-8")
    assert data_of(invoke("install", "--json"))["action"] == "updated"
    assert not old.exists()
    assert foreign.read_text(encoding="utf-8") == "mine\n"
    assert outside.read_text(encoding="utf-8") == "keep\n"


def test_non_empty_folder_without_marker_needs_force(cwd, home):
    dest = cwd / ".claude" / "skills" / "synthlog"
    dest.mkdir(parents=True)
    (dest / "mine.md").write_text("mine\n", encoding="utf-8")
    refused = invoke("install", "--json")
    assert refused.exit_code == 2
    assert json.loads(refused.output)["error"]["code"] == 2
    assert not (dest / "SKILL.md").exists()
    forced = data_of(invoke("install", "--force", "--json"))
    assert forced["action"] == "installed"
    assert (dest / "SKILL.md").is_file()
    assert (dest / "mine.md").read_text(encoding="utf-8") == "mine\n"


def test_empty_existing_folder_is_fine(cwd, home):
    (cwd / ".claude" / "skills" / "synthlog").mkdir(parents=True)
    assert data_of(invoke("install", "--json"))["action"] == "installed"


def test_unknown_target_is_exit_2(cwd, home):
    assert invoke("install", "--target", "cursor").exit_code == 2


# --- agents target ---------------------------------------------------------------------------


def section_count(text: str) -> tuple[int, int]:
    return text.count("<!-- synthlog:begin"), text.count(END)


def test_agents_creates_a_new_file(cwd, home):
    data = data_of(invoke("install", "--target", "agents", "--json"))
    agents = cwd / "AGENTS.md"
    assert data["action"] == "installed" and Path(data["path"]) == agents
    text = agents.read_text(encoding="utf-8")
    assert text.startswith(BEGIN + "\n") and text.rstrip().endswith(END)
    assert "synthlog skill show NAME" in text
    assert "name: synthlog" not in text  # no YAML frontmatter
    assert "## Rules (always)" in text
    assert section_count(text) == (1, 1)


def test_agents_keeps_other_content_byte_for_byte(cwd, home):
    agents = cwd / "AGENTS.md"
    before = b"# Project rules\n\nUse tabs.\r\nSecond line with trailing space \n"
    agents.write_bytes(before)
    assert data_of(invoke("install", "--target", "agents", "--json"))["action"] == "installed"
    after = agents.read_bytes()
    assert after.startswith(before + b"\n" + BEGIN.encode())
    assert section_count(after.decode()) == (1, 1)


def test_agents_second_install_replaces_only_the_section(cwd, home):
    agents = cwd / "AGENTS.md"
    head, tail = "# Head\n\n", "\n## Tail\nkeep me\n"
    agents.write_text(head, encoding="utf-8")
    invoke("install", "--target", "agents")
    text = agents.read_text(encoding="utf-8")
    agents.write_text(text.rstrip("\n") + tail, encoding="utf-8")
    assert data_of(invoke("install", "--target", "agents", "--json"))["action"] == "unchanged"
    edited = agents.read_text(encoding="utf-8").replace(
        "## Rules (always)", "## Rules (edited by hand)"
    )
    agents.write_text(edited, encoding="utf-8")
    assert data_of(invoke("install", "--target", "agents", "--json"))["action"] == "updated"
    final = agents.read_text(encoding="utf-8")
    assert section_count(final) == (1, 1)
    assert "edited by hand" not in final and "## Rules (always)" in final
    assert final.startswith(head + BEGIN) and final.endswith(END + tail)


def test_agents_keeps_crlf_line_endings(cwd, home):
    agents = cwd / "AGENTS.md"
    agents.write_bytes(b"# Rules\r\nbe nice\r\n")
    invoke("install", "--target", "agents")
    raw = agents.read_bytes()
    assert b"\n" not in raw.replace(b"\r\n", b"")
    assert invoke("install", "--target", "agents").exit_code == 0
    assert agents.read_bytes() == raw


@pytest.mark.parametrize(
    "content",
    [
        f"x\n{BEGIN}\nno end\n",
        f"x\n{END}\n",
        f"{END}\n{BEGIN}\n",
        f"{BEGIN}\na\n{END}\n{BEGIN}\nb\n{END}\n",
    ],
)
def test_agents_broken_markers_exit_1_and_write_nothing(cwd, home, content):
    agents = cwd / "AGENTS.md"
    agents.write_text(content, encoding="utf-8", newline="")
    before = agents.read_bytes()
    result = invoke("install", "--target", "agents", "--json")
    assert result.exit_code == 1
    assert json.loads(result.output)["error"]["code"] == 1
    assert agents.read_bytes() == before


def test_agents_with_global_is_exit_2(cwd, home):
    result = invoke("install", "--target", "agents", "--global")
    assert result.exit_code == 2
    assert "not supported" in result.output and "project folder" in result.output
    assert not (cwd / "AGENTS.md").exists() and not (home / "AGENTS.md").exists()


# --- show ------------------------------------------------------------------------------------


def test_show_default_is_skill_md(cwd, home):
    data = data_of(invoke("show", "--json"))
    assert data["name"] == "SKILL"
    assert data["content"] == (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
    text = invoke("show").output
    assert text.startswith("---") and "# synthlog" in text


def test_show_reference_and_unknown(cwd, home):
    data = data_of(invoke("show", "mode2", "--json"))
    assert data["name"] == "mode2"
    assert data["content"] == (SKILL_DIR / "references" / "mode2.md").read_text(encoding="utf-8")
    for name in ("mode1", "profiles", "ips-signatures"):
        assert invoke("show", name).exit_code == 0
    bad = invoke("show", "mode9")
    assert bad.exit_code == 2
    for name in ("SKILL", "mode1", "mode2", "profiles", "ips-signatures"):
        assert name in bad.output


def test_skill_root_falls_back_to_the_repo_folder():
    assert skill_files.skill_root() == SKILL_DIR


def test_wheel_config_ships_the_skill():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"skills/synthlog" = "synthlog/_skill"' in text


# --- every command and flag the skill names exists -------------------------------------------

_SKILL_FILES = [SKILL_DIR / "SKILL.md", *sorted((SKILL_DIR / "references").glob("*.md"))]
_FENCE = re.compile(r"^```.*?^```", re.S | re.M)
_SPAN = re.compile(r"`([^`\n]+)`")
_STOP = {"|", "||", "&&", ";", ">", ">>", "2>&1", "<"}


def _tree():
    root = typer.main.get_command(app)

    def opts(cmd) -> set[str]:
        found = {"--help"}
        for param in cmd.params:
            found.update(getattr(param, "opts", []))
            found.update(getattr(param, "secondary_opts", []))
        return found

    return root, opts


def _check(tokens: list[str], root, opts) -> str | None:
    """None when the mention is fine, else what is unknown."""
    cmd, allowed_global = root, opts(root)
    i = 0
    while i < len(tokens) and tokens[i].startswith("-"):  # global options before the command
        flag = tokens[i].split("=", 1)[0]
        if flag not in allowed_global:
            return f"unknown option {flag}"
        i += 1 if "=" in tokens[i] or flag == "--help" else 2
    path = ["synthlog"]
    while i < len(tokens) and hasattr(cmd, "commands"):
        token = tokens[i]
        if token.startswith("-"):
            break
        if token in cmd.commands:
            cmd = cmd.commands[token]
            path.append(token)
            i += 1
        elif re.fullmatch(r"[a-z][a-z-]*", token):
            return f"unknown command '{' '.join(path)} {token}'"
        else:
            break
    allowed = opts(cmd) | allowed_global
    for token in tokens[i:]:
        token = token.strip("[]()<>,.;:")
        if not re.fullmatch(r"--?[A-Za-z][\w-]*(=.*)?", token):
            continue
        flag = token.split("=", 1)[0]
        if flag not in allowed:
            return f"unknown option {flag} for '{' '.join(path)}'"
    return None


def _mentions(text: str, top: set[str]) -> list[str]:
    """Command lines from fenced blocks and inline spans that start with synthlog or a command."""
    found: list[str] = []
    for block in _FENCE.findall(text):
        for line in block.splitlines()[1:-1]:
            line = line.strip().removeprefix("$ ").strip()
            if line.startswith("synthlog "):
                found.append(line)
    outside = _FENCE.sub("", text)
    for span in _SPAN.findall(outside):
        first = span.split(" ", 1)[0]
        if first == "synthlog" or first in top:
            found.append(span)
    return found


def _tokens(mention: str) -> list[str]:
    try:
        words = shlex.split(mention, comments=False)
    except ValueError:
        words = mention.split()
    out: list[str] = []
    for word in words:
        if word in _STOP:
            break
        out.append(word)
    return out[1:] if out and out[0] == "synthlog" else out


def test_every_command_and_flag_in_the_skill_exists():
    root, opts = _tree()
    top = set(root.commands)
    unknown: list[str] = []
    total = 0
    for path in _SKILL_FILES:
        for mention in _mentions(path.read_text(encoding="utf-8"), top):
            total += 1
            problem = _check(_tokens(mention), root, opts)
            if problem:
                unknown.append(f"{path.name}: {problem}  <- {mention}")
    print("\n".join(unknown))
    assert total > 30, f"only {total} mentions found; the extractor is probably broken"
    assert not unknown, "\n" + "\n".join(unknown)


def test_the_checker_catches_a_made_up_flag_and_command():
    root, opts = _tree()
    assert _check(_tokens("synthlog run X --dry-run --samples 2"), root, opts) is None
    assert _check(_tokens("synthlog -w NAME profile validate P --mark"), root, opts) is None
    assert "--nope" in _check(_tokens("synthlog run X --nope"), root, opts)
    assert "unknown command" in _check(_tokens("synthlog scenario frobnicate"), root, opts)
