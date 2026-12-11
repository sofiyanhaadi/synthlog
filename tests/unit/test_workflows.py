"""Structure of the GitHub Actions workflows. They cannot run here, so this checks what a typo
would break: triggers, matrices, step names, the clean-clone command order and the release
permissions."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"


def _load(name: str) -> dict:
    path = WORKFLOWS / name
    if not path.is_file():
        pytest.skip("not a source checkout")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["on"] = data.pop(True, data.get("on"))  # YAML 1.1 reads the key `on` as True
    return data


def _steps_text(job: dict) -> str:
    return "\n".join(str(s.get("run", "")) for s in job["steps"])


def test_ci_triggers_and_permissions():
    ci = _load("ci.yml")
    assert {"push", "pull_request", "workflow_dispatch"} <= set(ci["on"])
    assert ci["permissions"] == {"contents": "read"}


def test_ci_matrix_and_steps():
    job = _load("ci.yml")["jobs"]["test"]
    assert job["strategy"]["fail-fast"] is False
    matrix = job["strategy"]["matrix"]
    assert matrix["os"] == ["ubuntu-latest", "windows-latest", "macos-latest"]
    assert matrix["python"] == ["3.11", "3.12", "3.13"]
    names = [s["name"] for s in job["steps"]]
    assert names == [
        "Check out",
        "Set up Python",
        "Install",
        "Lint",
        "Format check",
        "Point SYNTHLOG_HOME at a runner temp folder",
        "Restore samples cache",
        "Fetch samples",
        "Loopback aliases (macOS)",
        "Test",
    ]
    uses = [s["uses"] for s in job["steps"] if "uses" in s]
    assert uses == ["actions/checkout@v4", "actions/setup-python@v5", "actions/cache@v4"]
    assert job["steps"][1]["with"]["cache"] == "pip"
    text = _steps_text(job)
    for command in (
        'pip install -e ".[dev]"',
        "ruff check .",
        "ruff format --check .",
        "synthlog samples fetch",
        "pytest -q",
    ):
        assert command in text
    cache = next(s for s in job["steps"] if s["name"] == "Restore samples cache")
    assert "manifest.json" in cache["with"]["key"]
    assert text.index("synthlog samples fetch") < text.index("pytest -q")


def test_ci_wazuh_job_is_manual_linux_and_secret_based():
    ci = _load("ci.yml")
    job = ci["jobs"]["wazuh"]
    assert job["runs-on"] == "ubuntu-latest"
    assert "workflow_dispatch" in job["if"] and "inputs.wazuh" in job["if"]
    assert ci["on"]["workflow_dispatch"]["inputs"]["wazuh"]["type"] == "boolean"
    assert job["env"]["WAZUH_API_USER"] == "${{ secrets.WAZUH_API_USER }}"
    assert job["env"]["WAZUH_API_PASSWORD"] == "${{ secrets.WAZUH_API_PASSWORD }}"
    assert "pytest -q -m wazuh" in _steps_text(job)


def test_clean_clone_sequence():
    wf = _load("clean-clone.yml")
    assert set(wf["on"]) == {"push", "pull_request", "workflow_dispatch"}
    assert wf["on"]["push"]["branches"] == ["main"]
    assert wf["permissions"] == {"contents": "read"}
    job = wf["jobs"]["clean-clone"]
    assert set(job["strategy"]["matrix"]["os"]) == {"windows-latest", "ubuntu-latest"}
    assert job["defaults"]["run"]["shell"] == "bash"
    text = _steps_text(job)
    order = [
        "pipx install .",
        "synthlog samples fetch",
        "synthlog skill install --target claude --global",
        '"$HOME/.claude/skills/synthlog/SKILL.md"',
        "scenario check log4shell-dmz",
        "run log4shell-dmz --mode backfill --out file:",
        "GROUND_TRUTH.md manifest.jsonl run.json",
    ]
    positions = [text.index(item) for item in order]
    assert positions == sorted(positions)
    env_step = next(s for s in job["steps"] if "SYNTHLOG_HOME" in str(s.get("run", "")))
    for var in ("SYNTHLOG_HOME", "HOME", "USERPROFILE"):
        assert var in env_step["run"]


def test_release_publishes_with_trusted_publishing_only():
    release = _load("release.yml")
    assert release["on"]["push"] == {"tags": ["v*"]}
    assert "workflow_dispatch" in release["on"]
    assert release["permissions"] == {"contents": "read"}
    jobs = release["jobs"]
    assert "permissions" not in jobs["build"]  # only the publish jobs get an OIDC token
    for name, index in (("publish-pypi", "pypi"), ("publish-testpypi", "testpypi")):
        job = jobs[name]
        assert job["needs"] == "build"
        assert job["permissions"] == {"id-token": "write"}
        assert job["environment"]["name"] == index
        publish = job["steps"][-1]
        assert publish["uses"] == "pypa/gh-action-pypi-publish@release/v1"
        assert "password" not in publish.get("with", {})  # no API token
    assert jobs["publish-pypi"]["if"] == "startsWith(github.ref, 'refs/tags/v')"
    assert jobs["publish-testpypi"]["if"] == "github.event_name == 'workflow_dispatch'"
    assert jobs["publish-testpypi"]["steps"][-1]["with"]["repository-url"] == (
        "https://test.pypi.org/legacy/"
    )


def test_release_build_checks_before_upload():
    steps = _load("release.yml")["jobs"]["build"]["steps"]
    names = [s["name"] for s in steps]
    assert names.index("Store the distributions") == len(names) - 1
    for check in (
        "Check metadata",
        "Tag matches the package version",
        "Wheel ships the profiles and the skill",
        "Smoke test the wheel",
    ):
        assert names.index(check) < names.index("Store the distributions")
    text = _steps_text({"steps": steps})
    assert "twine check --strict dist/*" in text
    assert "synthlog/_profiles/" in text and "synthlog/_skill/SKILL.md" in text
