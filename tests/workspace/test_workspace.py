import json

import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app

runner = CliRunner()


def run(*args):
    return runner.invoke(app, list(args))


def jrun(*args):
    result = run(*args, "--json")
    return result, json.loads(result.stdout)


def test_init_layout_and_registry(synthlog_home):
    result, doc = jrun("workspace", "init", "infra-a", "--description", "Infra A")
    assert result.exit_code == 0
    folder = synthlog_home / "infra-a"
    assert doc["data"] == {"name": "infra-a", "path": str(folder.resolve())}
    assert doc["home"] == str(synthlog_home)
    assert doc["workspace"] is None
    for sub in ("environments", "streams", "scenarios", "profiles", "runs"):
        assert (folder / sub).is_dir()
    assert (folder / ".gitignore").read_text().strip() == "runs/"
    cfg = yaml.safe_load((folder / "synthlog.yaml").read_text())
    assert cfg["name"] == "infra-a" and cfg["description"] == "Infra A"
    registry = yaml.safe_load((synthlog_home / "workspaces.yaml").read_text())
    assert registry == {"infra-a": str(folder.resolve())}


def test_init_custom_path(tmp_path):
    target = tmp_path / "elsewhere" / "ws"
    assert run("workspace", "init", "ws1", "--path", str(target)).exit_code == 0
    assert (target / "synthlog.yaml").is_file()


def test_init_duplicate_and_bad_names():
    assert run("workspace", "init", "a").exit_code == 0
    assert run("workspace", "init", "a").exit_code == 2
    for bad in ("Bad", "-x", "a b", "x" * 65):
        assert run("workspace", "init", bad).exit_code == 2


def test_init_nonempty_folder(tmp_path):
    target = tmp_path / "full"
    target.mkdir()
    (target / "f.txt").write_text("x")
    assert run("workspace", "init", "z", "--path", str(target)).exit_code == 2


def test_list_and_last_run(synthlog_home):
    run("workspace", "init", "a", "--description", "d")
    folder = synthlog_home / "a"
    (folder / "runs" / "run-1").mkdir()
    result, doc = jrun("workspace", "list")
    assert result.exit_code == 0
    [entry] = doc["data"]["workspaces"]
    assert entry["name"] == "a" and entry["description"] == "d"
    assert entry["exists"] is True and entry["last_run"] == "run-1"
    assert doc["data"]["home"] == str(synthlog_home)


def test_forget_keeps_folder(synthlog_home):
    run("workspace", "init", "a")
    result, doc = jrun("workspace", "forget", "a")
    assert result.exit_code == 0
    assert (synthlog_home / "a" / "synthlog.yaml").is_file()
    assert doc["data"]["name"] == "a"
    _, doc = jrun("workspace", "list")
    assert doc["data"]["workspaces"] == []
    assert run("workspace", "forget", "a").exit_code == 2


def test_list_marks_missing_folder(synthlog_home):
    run("workspace", "init", "a")
    (synthlog_home / "a" / "synthlog.yaml").unlink()
    _, doc = jrun("workspace", "list")
    assert doc["data"]["workspaces"][0]["exists"] is False


def test_resolve_flag_name_and_path(tmp_path):
    run("workspace", "init", "a")
    _, doc = jrun("-w", "a", "workspace", "current")
    assert doc["workspace"]["name"] == "a" and doc["workspace"]["source"] == "flag"
    _, doc = jrun("-w", doc["workspace"]["path"], "workspace", "current")
    assert doc["workspace"]["source"] == "flag"
    assert run("-w", "nope", "workspace", "current").exit_code == 2


def test_resolve_flag_beats_env(monkeypatch):
    run("workspace", "init", "a")
    run("workspace", "init", "b")
    monkeypatch.setenv("SYNTHLOG_WORKSPACE", "b")
    _, doc = jrun("-w", "a", "workspace", "current")
    assert doc["workspace"]["name"] == "a"


def test_resolve_env(monkeypatch):
    run("workspace", "init", "b")
    monkeypatch.setenv("SYNTHLOG_WORKSPACE", "b")
    _, doc = jrun("workspace", "current")
    assert doc["workspace"]["name"] == "b" and doc["workspace"]["source"] == "env"


def test_resolve_cwd_nested(synthlog_home, monkeypatch):
    run("workspace", "init", "a")
    nested = synthlog_home / "a" / "runs" / "deep"
    nested.mkdir()
    monkeypatch.chdir(nested)
    _, doc = jrun("workspace", "current")
    assert doc["workspace"]["name"] == "a" and doc["workspace"]["source"] == "cwd"


def test_resolve_default_autocreate(synthlog_home):
    assert not (synthlog_home / "default").exists()
    result = run("workspace", "current")
    assert result.exit_code == 0
    first_line = result.stdout.splitlines()[0]
    assert first_line == f"workspace: default ({(synthlog_home / 'default').resolve()})"
    _, doc = jrun("workspace", "current")
    assert doc["workspace"]["source"] == "default"
    registry = yaml.safe_load((synthlog_home / "workspaces.yaml").read_text())
    assert "default" in registry


def test_library_commands_do_not_resolve(synthlog_home):
    _, doc = jrun("version")
    assert doc["workspace"] is None and doc["home"] == str(synthlog_home)
    assert run("schema", "workspace").exit_code == 0
    assert not (synthlog_home / "default").exists()
    assert not (synthlog_home / "workspaces.yaml").exists()


def test_malformed_config_yaml(synthlog_home):
    synthlog_home.mkdir()
    (synthlog_home / "config.yaml").write_text("library: [unclosed\n")
    result, doc = jrun("workspace", "current")
    assert result.exit_code == 1 and doc["error"]["path"]
    (synthlog_home / "config.yaml").write_text("bogus: 1\n")
    result, doc = jrun("workspace", "current")
    assert result.exit_code == 1 and doc["error"]["path"] == "bogus"


def test_malformed_workspace_yaml(synthlog_home):
    run("workspace", "init", "a")
    (synthlog_home / "a" / "synthlog.yaml").write_text("name: a\ndefaults:\n  products: [x]\n")
    result, doc = jrun("-w", "a", "workspace", "current")
    assert result.exit_code == 1
    assert doc["error"]["path"] == "defaults.products"
    (synthlog_home / "a" / "synthlog.yaml").write_text("description: no name\n")
    result, doc = jrun("-w", "a", "workspace", "current")
    assert result.exit_code == 1 and doc["error"]["path"] == "name"


def test_schema_workspace():
    result = run("schema", "workspace")
    assert result.exit_code == 0
    schema = json.loads(result.stdout)
    assert schema["type"] == "object"
    assert schema["required"] == ["name"]
    assert "defaults" in schema["properties"]


def test_schema_unknown_kind():
    result = run("schema", "nope")
    assert result.exit_code == 2
    assert "workspace" in result.stderr
