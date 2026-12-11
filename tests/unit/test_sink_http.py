"""HTTP sink against an in-process stdlib server: batching, NDJSON, wrapping, token, retries."""

from __future__ import annotations

import json
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import InputError, SendError
from synthlog.output import http as http_module
from synthlog.output.http import HttpSink, parse_http_uri, wrap_line
from synthlog.output.identity import is_local_address
from synthlog.output.sinks import open_sink

# macOS answers only on 127.0.0.1 until aliases are added (`sudo ifconfig lo0 alias 127.0.0.2 up`).
LOOPBACK_ALIASES = is_local_address("127.0.0.2") and is_local_address("127.0.0.3")
needs_loopback_aliases = pytest.mark.skipif(
    not LOOPBACK_ALIASES, reason="loopback aliases 127.0.0.2 and 127.0.0.3 are not configured"
)

ROOT = Path(__file__).parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "profiles"
IPS = "fortinet.fortigate.utm_ips"
ALERT = "trendmicro.vision_one.alert"
START = "2026-11-30T07:00:00Z"
runner = CliRunner()


class Receiver:
    """A local HTTP server that records every POST and answers with the queued statuses."""

    def __init__(self, statuses: list[int] | None = None, default: int = 200) -> None:
        self.requests: list[dict] = []
        self.statuses = list(statuses or [])
        self.default = default
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - the http.server hook name
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                outer.requests.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body,
                        "peer": self.client_address[0],
                    }
                )
                status = outer.statuses.pop(0) if outer.statuses else outer.default
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/ingest"

    def lines(self) -> list[bytes]:
        return [line for r in self.requests for line in r["body"].splitlines()]

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def receiver():
    server = Receiver()
    yield server
    server.stop()


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(http_module.time, "sleep", lambda seconds: None)


def sink_for(url: str, **kwargs) -> HttpSink:
    return HttpSink(parse_http_uri(url), **kwargs)


# --- the URI --------------------------------------------------------------------------------


def test_parse_defaults_and_options():
    t = parse_http_uri(
        "https://siem.example.com:8088/services/collector?batch=20&token_env=MY_TOKEN"
    )
    assert (t.url, t.batch, t.token_env) == (
        "https://siem.example.com:8088/services/collector",
        20,
        "MY_TOKEN",
    )
    assert t.uri == "https://siem.example.com:8088/services/collector?batch=20&token_env=MY_TOKEN"
    plain = parse_http_uri("http://127.0.0.1:8080")
    assert (plain.url, plain.batch, plain.token_env) == ("http://127.0.0.1:8080/", 500, None)


@pytest.mark.parametrize(
    "spec, reason",
    [
        ("http://:8080/x", "missing host"),
        ("http://user:pw@host/x", "credentials"),
        ("http://host/x?batch=0", "batch must be between"),
        ("http://host/x?batch=lots", "whole number"),
        ("http://host/x?token=abc", "unknown option"),
        ("http://host/x?batch=1&batch=2", "twice"),
        ("http://host/x?token_env=abc123def.ghi-jkl", "NAME of an environment variable"),
        ("http://host/x?token_env=Bearer%20abc", "NAME of an environment variable"),
        ("http://host:99999/x", "out of range"),
    ],
)
def test_parse_rejects_bad_targets(spec, reason):
    with pytest.raises(InputError, match=reason):
        parse_http_uri(spec)


def test_open_sink_builds_an_http_sink_without_connecting(tmp_path):
    sink = open_sink("http://127.0.0.1:9/ingest?batch=3", tmp_path)
    assert sink.type == "http" and sink.target == "http://127.0.0.1:9/ingest?batch=3"


def test_token_env_must_be_set():
    with pytest.raises(InputError, match="MISSING_TOKEN_VAR is not set"):
        sink_for("http://127.0.0.1:9/x?token_env=MISSING_TOKEN_VAR", environ={})


# --- body: NDJSON and the wrapping rule ------------------------------------------------------


def test_json_lines_are_sent_as_they_are_and_others_are_wrapped():
    event = '{"id":"WB-1","score":42}'
    assert wrap_line(event, "host-a", "p.id") == event.encode()
    wrapped = json.loads(wrap_line("a=1 b=2", "FGT-1", "fortinet.fortigate.utm_ips"))
    assert wrapped == {
        "message": "a=1 b=2",
        "host": "FGT-1",
        "profile": "fortinet.fortigate.utm_ips",
    }
    # a syslog line with a JSON body is not itself JSON, so it is wrapped whole
    syslog = '<14>Nov 30 07:00:00 h app: {"a":1}'
    assert json.loads(wrap_line(syslog, "h", "p"))["message"] == syslog
    # JSON that is not an object, or invalid JSON, is wrapped too
    assert json.loads(wrap_line("[1,2]", "h", "p"))["message"] == "[1,2]"
    assert json.loads(wrap_line("{not json", "h", "p"))["message"] == "{not json"
    # without a known profile the key is left out
    assert "profile" not in json.loads(wrap_line("x", "h", ""))


def test_a_json_object_spread_over_lines_is_compacted_to_one_line():
    assert wrap_line('{\n "a": 1,\n "b": "x"\n}', "h", "p") == b'{"a":1,"b":"x"}'


def test_batches_by_count_and_flushes_the_rest(receiver):
    sink = sink_for(receiver.url + "?batch=4")
    sink.configure({"dev": "FGT-1"}, None)
    for i in range(10):
        sink.write("dev", f"line {i}", "p.id")
    assert len(receiver.requests) == 2  # two full batches sent, two lines buffered
    sink.flush()
    sink.close()
    assert [len(r["body"].splitlines()) for r in receiver.requests] == [4, 4, 2]
    request = receiver.requests[0]
    assert request["path"] == "/ingest"
    assert request["headers"]["content-type"] == "application/x-ndjson"
    assert "authorization" not in request["headers"]
    first = json.loads(receiver.lines()[0])
    assert first == {"message": "line 0", "host": "FGT-1", "profile": "p.id"}
    assert body_ends_with_newline(receiver.requests[0]["body"])
    assert (sink.sent, sink.failed, sink.requests) == (10, 0, 3)


def body_ends_with_newline(body: bytes) -> bool:
    return body.endswith(b"\n") and not body.endswith(b"\n\n")


def test_a_batch_is_also_sent_after_one_second():
    server = Receiver()
    now = [100.0]
    try:
        sink = sink_for(server.url, clock=lambda: now[0])
        sink.write("dev", "first")
        now[0] += 0.5
        sink.write("dev", "second")
        assert server.requests == []  # under a second, under the batch size
        now[0] += 0.6
        sink.write("dev", "third")
        assert len(server.requests) == 1 and len(server.lines()) == 3
        sink.close()
    finally:
        server.stop()


def test_each_device_has_its_own_batch(receiver):
    sink = sink_for(receiver.url + "?batch=2")
    for name in ("a", "b", "a", "b"):
        sink.write(name, f"from {name}")
    sink.close()
    assert [len(r["body"].splitlines()) for r in receiver.requests] == [2, 2]
    for request in receiver.requests:
        hosts = {json.loads(line)["host"] for line in request["body"].splitlines()}
        assert len(hosts) == 1


# --- token ----------------------------------------------------------------------------------


def test_bearer_token_comes_from_the_named_environment_variable(receiver):
    sink = sink_for(
        receiver.url + "?token_env=SYNTHLOG_TEST_TOKEN",
        environ={"SYNTHLOG_TEST_TOKEN": "s3cr3t-value"},
    )
    sink.write("dev", "x")
    sink.close()
    assert receiver.requests[0]["headers"]["authorization"] == "Bearer s3cr3t-value"
    assert "s3cr3t-value" not in repr(sink) and "s3cr3t-value" not in sink.target


# --- retries and errors ---------------------------------------------------------------------


def test_a_failed_post_is_retried_and_then_succeeds():
    server = Receiver(statuses=[503, 500])
    try:
        sink = sink_for(server.url)
        sink.write("dev", "x")
        sink.flush()
        sink.close()
        assert len(server.requests) == 3  # two failures, then the third attempt works
        assert (sink.sent, sink.failed) == (1, 0)
    finally:
        server.stop()


def test_three_failures_raise_send_error_and_count_the_lost_events():
    server = Receiver(default=500)
    try:
        sink = sink_for(server.url)
        sink.write("dev", "x")
        sink.write("dev", "y")
        with pytest.raises(SendError, match="HTTP 500") as caught:
            sink.flush()
        assert "after 3 attempts" in caught.value.message
        assert len(server.requests) == 3
        assert (sink.sent, sink.failed) == (0, 2)
        sink.close()
    finally:
        server.stop()


def test_connection_errors_are_retried_then_a_send_error():
    attempts: list[int] = []

    def refuse(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        raise httpx.ConnectError("connection refused", request=request)

    sink = sink_for(
        "http://127.0.0.1:9/x", transport_factory=lambda ip: httpx.MockTransport(refuse)
    )
    sink.write("dev", "x")
    with pytest.raises(SendError, match="ConnectError: connection refused"):
        sink.flush()
    assert len(attempts) == 3
    sink.close()


def test_backoff_waits_between_attempts():
    server = Receiver(default=500)
    waits: list[float] = []
    try:
        sink = sink_for(server.url, sleep=waits.append)
        sink.write("dev", "x")
        with pytest.raises(SendError):
            sink.flush()
        assert waits == list(http_module.BACKOFF) and len(waits) == 2
        sink.close()
    finally:
        server.stop()


# --- bind -----------------------------------------------------------------------------------


@needs_loopback_aliases
def test_each_device_posts_from_its_own_local_address(receiver):
    sink = sink_for(receiver.url + "?batch=1")
    sink.configure({}, {"a": "127.0.0.2", "b": "127.0.0.3"})
    sink.write("a", "x")
    sink.write("b", "y")
    sink.write("c", "z")
    sink.close()
    peers = [(json.loads(r["body"])["message"], r["peer"]) for r in receiver.requests]
    assert sorted(peers) == [("x", "127.0.0.2"), ("y", "127.0.0.3"), ("z", "127.0.0.1")]


# --- through the CLI ------------------------------------------------------------------------


@pytest.fixture
def library(tmp_path, synthlog_home) -> Path:
    lib = tmp_path / "lib"
    for rel in ("fortinet/fortigate/utm_ips", "trendmicro/vision_one/alert"):
        target = lib / f"{rel}.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(FIXTURES / f"{rel}.yaml", target)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


def fire(*args: str):
    return runner.invoke(app, ["fire", "--allow-draft", "--start", START, *args])


def run_record(result) -> dict:
    data = json.loads(result.stdout)["data"]
    return json.loads((Path(data["run_dir"]) / "run.json").read_text(encoding="utf-8"))


def test_fire_kv_profile_wraps_each_line(library, receiver):
    result = fire(IPS, "--count", "25", "--out", receiver.url + "?batch=10", "--json")
    assert result.exit_code == 0, result.stdout
    lines = [json.loads(line) for line in receiver.lines()]
    assert len(lines) == 25 and len(receiver.requests) == 3
    assert all(set(item) == {"message", "host", "profile"} for item in lines)
    assert {item["profile"] for item in lines} == {IPS}
    assert all("devname=" in item["message"] for item in lines)
    record = run_record(result)
    assert record["sink"] == {
        "type": "http",
        "target": receiver.url + "?batch=10",
        "events_accepted": 25,
        "events_failed": 0,
    }
    assert record["counts"]["total"] == 25 and record["errors"] == []


def test_fire_json_profile_is_sent_as_is(library, receiver):
    result = fire(ALERT, "--count", "6", "--out", receiver.url, "--json")
    assert result.exit_code == 0, result.stdout
    lines = [json.loads(line) for line in receiver.lines()]
    assert len(lines) == 6
    assert all("message" not in item and item["alertProvider"] == "SAE" for item in lines)


def test_fire_to_a_failing_server_exits_3_with_the_counts_in_run_json(library):
    server = Receiver(default=503)
    try:
        result = fire(IPS, "--count", "10", "--out", server.url, "--json")
        assert result.exit_code == 3, result.stdout
        envelope = json.loads(result.stdout)
        assert envelope["error"]["type"] == "SendError"
        run_dir = Path(envelope["data"]["run_dir"])
        record = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        assert record["errors"][0]["type"] == "SendError"
        assert record["sink"]["events_failed"] == 10 and record["sink"]["events_accepted"] == 0
        assert len(server.requests) == 3
    finally:
        server.stop()


def test_fire_with_token_env_sends_bearer_and_unset_variable_exits_2(
    library, receiver, monkeypatch
):
    out = receiver.url + "?token_env=SYNTHLOG_HTTP_TEST_TOKEN"
    result = fire(IPS, "--count", "2", "--out", out, "--json")
    assert result.exit_code == 2
    assert "SYNTHLOG_HTTP_TEST_TOKEN is not set" in json.loads(result.stdout)["error"]["message"]
    assert receiver.requests == []
    monkeypatch.setenv("SYNTHLOG_HTTP_TEST_TOKEN", "tok-123")
    result = fire(IPS, "--count", "2", "--out", out, "--json")
    assert result.exit_code == 0, result.stdout
    assert receiver.requests[0]["headers"]["authorization"] == "Bearer tok-123"
    assert "tok-123" not in result.stdout
    assert "tok-123" not in json.dumps(run_record(result))


def test_dry_run_with_an_http_target_connects_nowhere(library):
    result = fire(IPS, "--count", "2", "--out", "http://127.0.0.1:9/ingest", "--dry-run", "--json")
    assert result.exit_code == 0, result.stdout
    assert (
        json.loads(result.stdout)["data"]["plan"]["target"] == "http://127.0.0.1:9/ingest?batch=500"
    )


@needs_loopback_aliases
def test_bind_with_http_sink_posts_each_device_from_its_address(library, receiver, tmp_path):
    import yaml

    ws = tmp_path / "ws"
    (ws / "streams").mkdir(parents=True)
    (ws / "synthlog.yaml").write_text("name: t\n", encoding="utf-8")
    stream = {
        "id": "two",
        "sources": [
            {"profile": IPS, "device": "fgt-a", "source_ip": "127.0.0.2"},
            {"profile": ALERT, "device": "v1-a", "source_ip": "127.0.0.3"},
        ],
    }
    (ws / "streams" / "two.yaml").write_text(yaml.safe_dump(stream), encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "-w", str(ws), "fire", "--allow-draft", "--stream", "two", "--count", "20",
            "--identity", "bind", "--out", receiver.url + "?batch=5", "--json",
        ],
    )  # fmt: skip
    assert result.exit_code == 0, result.stdout
    assert {r["peer"] for r in receiver.requests} == {"127.0.0.2", "127.0.0.3"}
    for request in receiver.requests:
        for line in request["body"].splitlines():
            item = json.loads(line)
            if request["peer"] == "127.0.0.2":
                assert item["host"] == "fgt-a" and "devname=" in item["message"]
            else:
                assert item["alertProvider"] == "SAE"
