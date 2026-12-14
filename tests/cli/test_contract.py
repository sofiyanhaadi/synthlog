import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from synthlog import __version__
from synthlog.cli.main import app
from synthlog.cli.output import run_service
from synthlog.errors import InputError, SendError, ValidationFailed
from synthlog.models.common import VersionInfo

runner = CliRunner()


def _wrapped_app(call, as_json: bool) -> typer.Typer:
    wrapper = typer.Typer()

    @wrapper.command()
    def go() -> None:
        run_service(call, as_json=as_json)

    @wrapper.command()
    def other() -> None:  # keeps `go` as an explicit subcommand
        pass

    return wrapper


def _raiser(exc):
    def call():
        raise exc

    return call


def test_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "version" in result.output


def test_version_text():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_version_json():
    result = runner.invoke(app, ["version", "--json"])
    assert result.exit_code == 0
    doc = json.loads(result.output)
    assert doc["ok"] is True
    assert doc["data"]["version"] == __version__


@pytest.mark.parametrize(
    ("exc_cls", "code"), [(ValidationFailed, 1), (InputError, 2), (SendError, 3)]
)
def test_error_json(exc_cls, code):
    exc = exc_cls("bad thing", path="fields[3].gen")
    result = runner.invoke(_wrapped_app(_raiser(exc), True), ["go"])
    assert result.exit_code == code
    doc = json.loads(result.stdout)
    assert isinstance(doc.pop("home"), str)
    assert doc.pop("workspace") is None
    assert doc == {
        "ok": False,
        "error": {
            "code": code,
            "type": exc_cls.__name__,
            "message": "bad thing",
            "path": "fields[3].gen",
        },
    }


def test_error_json_null_path():
    result = runner.invoke(_wrapped_app(_raiser(InputError("nope")), True), ["go"])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["error"]["path"] is None


@pytest.mark.parametrize(
    ("exc_cls", "code"), [(ValidationFailed, 1), (InputError, 2), (SendError, 3)]
)
def test_error_text(exc_cls, code):
    runner_split = CliRunner()
    exc = exc_cls("bad thing", path="fields[3].gen")
    result = runner_split.invoke(_wrapped_app(_raiser(exc), False), ["go"])
    assert result.exit_code == code
    assert result.stdout == ""
    assert result.stderr.strip() == "error: bad thing (at fields[3].gen)"


def test_error_text_without_path():
    result = runner.invoke(_wrapped_app(_raiser(InputError("nope")), False), ["go"])
    assert result.exit_code == 2
    assert result.stderr.strip() == "error: nope"


def test_success_json_envelope():
    call = lambda: VersionInfo(version="1", python="3")  # noqa: E731
    result = runner.invoke(_wrapped_app(call, True), ["go"])
    assert result.exit_code == 0
    doc = json.loads(result.stdout)
    assert isinstance(doc.pop("home"), str)
    assert doc.pop("workspace") is None
    assert doc == {"ok": True, "data": {"version": "1", "python": "3"}}


def test_unexpected_exception_propagates():
    result = runner.invoke(_wrapped_app(_raiser(RuntimeError("boom")), True), ["go"])
    assert result.exit_code != 0
    assert isinstance(result.exception, RuntimeError)


def test_json_on_a_redirected_stdout_is_utf8(tmp_path):
    # A pipe on Windows defaults to the ANSI code page; PYTHONIOENCODING simulates that anywhere.
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    env["PYTHONIOENCODING"] = "cp1252"
    env["SYNTHLOG_HOME"] = str(tmp_path)
    library = Path(__file__).parents[1] / "fixtures" / "profiles"
    (tmp_path / "config.yaml").write_text(f"library: {library.as_posix()}\n", encoding="utf-8")
    code = "from synthlog.cli.main import app; app()"
    args = ["profile", "show", "microsoft.windows.sysmon", "--json"]
    done = subprocess.run(
        [sys.executable, "-c", code, *args], capture_output=True, env=env, check=True
    )
    doc = json.loads(done.stdout.decode("utf-8"))  # raises if the bytes are cp1252
    assert doc["ok"] is True
    assert "®" in done.stdout.decode("utf-8")  # "Microsoft(R) Windows(R)" in the profile
