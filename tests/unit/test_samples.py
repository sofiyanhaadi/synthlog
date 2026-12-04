import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.config import repo_root
from synthlog.samples import fetch as fetch_mod
from synthlog.samples.manifest import PILOT_PACKAGES, load_manifest, package_paths

runner = CliRunner()
COMMIT = load_manifest()["commit"]
FORTI = "packages/fortinet_fortigate/data_stream/log/_dev/test/pipeline/test-fortinet-7-4.log"


@pytest.fixture(autouse=True)
def _fast(monkeypatch):
    monkeypatch.setattr(fetch_mod, "RETRY_DELAY", 0)


class Server:
    """Counts requests and serves fake content; paths in `fail` return 404."""

    def __init__(self, fail=()):
        self.fail = set(fail)
        self.hits: list[str] = []

    def factory(self):
        def handler(request: httpx.Request) -> httpx.Response:
            prefix = f"/elastic/integrations/{COMMIT}/"
            assert request.url.host == "raw.githubusercontent.com"
            assert request.url.path.startswith(prefix)
            path = request.url.path[len(prefix) :]
            self.hits.append(path)
            if path in self.fail:
                return httpx.Response(404)
            return httpx.Response(200, content=f"content of {path}\n".encode())

        return lambda: httpx.Client(transport=httpx.MockTransport(handler))


def _patch(monkeypatch, server):
    monkeypatch.setattr(fetch_mod, "make_client", server.factory())


def _run(*args):
    return runner.invoke(app, ["samples", *args])


def _dest(home: Path) -> Path:
    return home / "samples" / "elastic-integrations" / COMMIT


def test_manifest_has_pilot_packages():
    m = load_manifest()
    assert set(PILOT_PACKAGES) <= set(m["packages"])
    assert len(m["commit"]) == 40
    assert FORTI in package_paths(m, "fortinet_fortigate")
    assert m["license"]["root"] == "LICENSE.txt"
    assert m["license"]["texts"]


def test_fetch_writes_files_licenses_and_source(monkeypatch, synthlog_home):
    server = Server()
    _patch(monkeypatch, server)
    res = _run("fetch", "--only", "fortinet_fortigate", "--json")
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)["data"]
    m = load_manifest()
    expected = len(package_paths(m, "fortinet_fortigate")) + 2
    assert data["downloaded"] == expected
    assert data["skipped"] == 0 and data["failed"] == 0
    dest = _dest(synthlog_home)
    assert data["destination"] == str(dest)
    assert (dest / FORTI).read_text() == f"content of {FORTI}\n"
    assert (dest / "LICENSE.txt").is_file()
    assert (dest / "licenses" / "Elastic-2.0.txt").is_file()
    source = (dest / "SOURCE.md").read_text()
    assert COMMIT in source and "Elastic License 2.0" in source
    assert not list(dest.rglob("*.part"))


def test_second_run_skips_and_force_redownloads(monkeypatch, synthlog_home):
    server = Server()
    _patch(monkeypatch, server)
    first = json.loads(_run("fetch", "--only", "trend_micro_vision_one", "--json").output)["data"]
    n = len(server.hits)
    second = json.loads(_run("fetch", "--only", "trend_micro_vision_one", "--json").output)["data"]
    assert second["downloaded"] == 0 and second["skipped"] == first["downloaded"]
    assert len(server.hits) == n
    forced = json.loads(
        _run("fetch", "--only", "trend_micro_vision_one", "--force", "--json").output
    )["data"]
    assert forced["downloaded"] == first["downloaded"]
    assert len(server.hits) == 2 * n


def test_failed_file_exits_3_and_reports_path(monkeypatch):
    _patch(monkeypatch, Server(fail=[FORTI]))
    res = _run("fetch", "--only", "fortinet_fortigate", "--json")
    assert res.exit_code == 3
    body = json.loads(res.output)
    assert body["ok"] is False and body["error"]["type"] == "SendError"
    assert body["data"]["failed_paths"] == [FORTI]
    assert body["data"]["downloaded"] > 0


def test_unknown_package_exits_2(monkeypatch):
    server = Server()
    _patch(monkeypatch, server)
    res = _run("fetch", "--only", "nosuchpkg", "--json")
    assert res.exit_code == 2
    assert "nosuchpkg" in json.loads(res.output)["error"]["message"]
    assert server.hits == []


def test_default_is_pilot_and_all_is_everything():
    m = load_manifest()
    from synthlog.samples.manifest import select_packages

    assert select_packages(m, None, False) == list(PILOT_PACKAGES)
    assert select_packages(m, None, True) == sorted(m["packages"])


def _fetch_forti(monkeypatch):
    _patch(monkeypatch, Server())
    assert _run("fetch", "--only", "fortinet_fortigate").exit_code == 0


def test_resolve_elastic_full_and_short_prefix(monkeypatch, synthlog_home):
    _fetch_forti(monkeypatch)
    for prefix in (COMMIT, COMMIT[:7], COMMIT[:12]):
        res = _run("resolve", f"elastic-integrations@{prefix}:{FORTI}", "--json")
        assert res.exit_code == 0, res.output
        assert Path(json.loads(res.output)["data"]["path"]) == _dest(synthlog_home) / FORTI


def test_resolve_missing_file_hints_fetch(monkeypatch):
    _fetch_forti(monkeypatch)
    ref = f"elastic-integrations@{COMMIT[:7]}:packages/panw/data_stream/panos/x.log"
    res = _run("resolve", ref, "--json")
    assert res.exit_code == 2
    assert "synthlog samples fetch --only panw" in json.loads(res.output)["error"]["message"]


def test_resolve_unfetched_commit_and_ambiguous(synthlog_home):
    res = _run("resolve", f"elastic-integrations@{COMMIT[:7]}:packages/panw/x.log")
    assert res.exit_code == 2
    base = synthlog_home / "samples" / "elastic-integrations"
    (base / "abcdef1aaa").mkdir(parents=True)
    (base / "abcdef1bbb").mkdir()
    res = _run("resolve", "elastic-integrations@abcdef1:packages/panw/x.log")
    assert res.exit_code == 2 and "ambiguous" in res.output


@pytest.mark.parametrize(
    "ref",
    [
        "bogus",
        "http://example.com/x.log",
        "elastic-integrations@abc:packages/x.log",  # prefix shorter than 7
        f"elastic-integrations@{COMMIT[:7]}:../../etc/passwd",
        "synthlog:samples/../pyproject.toml",
        "synthlog:other/x",
    ],
)
def test_resolve_bad_refs_exit_2(ref):
    assert _run("resolve", ref).exit_code == 2


def test_resolve_bundled():
    rel = "fortinet_fortigate/log/utm-ips-log4shell.log"
    res = _run("resolve", f"synthlog:samples/{rel}", "--json")
    assert res.exit_code == 0, res.output
    path = Path(json.loads(res.output)["data"]["path"])
    assert path.is_file() and path == repo_root() / "samples" / rel
    assert _run("resolve", "synthlog:samples/nope.log").exit_code == 2


def test_no_elastic_samples_copied_into_repo():
    root = repo_root()
    assert root is not None
    elastic_names = {
        name
        for m in load_manifest()["packages"].values()
        for ds in m.values()
        for name in ds["files"]
    }
    skip = {".venv", ".git", "samples", "node_modules", ".pytest_cache", ".ruff_cache"}
    offenders = []
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        if rel.parts[0] in skip or not path.is_file():
            continue
        if path.suffix in {".log", ".json"} and (
            path.name in elastic_names or path.name.startswith("test-")
        ):
            offenders.append(str(rel))
    assert not offenders
    assert not any(p.name == "elastic-integrations" for p in (root / "samples").rglob("*"))
