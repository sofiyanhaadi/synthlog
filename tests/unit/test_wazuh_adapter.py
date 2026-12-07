"""Wazuh `/logtest` adapter, `profile validate --wazuh` and `doctor --wazuh` (mock API only)."""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.validate.targets import wazuh

ROOT = Path(__file__).parents[2]
FIXTURE = ROOT / "tests" / "fixtures" / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
PID = "fortinet.fortigate.utm_ips"
COMMIT = "7500e656"
ELASTIC_PATH = "packages/fortinet_fortigate/data_stream/log/_dev/test/pipeline/elastic-like.log"
ELASTIC_REF = f"elastic-integrations@{COMMIT}:{ELASTIC_PATH}"
BUNDLED_REF = "synthlog:samples/fortinet_fortigate/log/utm-ips-log4shell.log"
URL = "https://wazuh.test:55000"
USER = "svc-synthlog-7f3a"
PASSWORD = "pw-Zk93-distinct-hunter2"
JWT = "eyJfake.jwt-token-0a1b2c.sig"
SESSION = "logtest-session-5d6e7f"
runner = CliRunner()

SAMPLE = (
    '<185>date=2026-03-01 time=10:00:00 devname="FGT-A" devid="FG100FTK23000009" '
    'eventtime=1772359200000000000 tz="+0100" logid="0419016384" type="utm" subtype="ips" '
    'level="alert" srcip=203.0.113.9 dstip=10.0.0.5 action="dropped" '
    'attack="Some.Attack" attackid=12345 url="/x"'
)


class FakeWazuh:
    """A tiny Wazuh API: records requests and answers /logtest from `decode`."""

    def __init__(self, *, decoder="fortigate-firewall-v5", parent=None, rule=None, status=None):
        self.decoder, self.parent, self.rule, self.status = decoder, parent, rule, status
        self.requests: list[httpx.Request] = []
        self.events: list[str] = []
        self.logtest_tokens: list[str | None] = []
        self.formats: list[tuple[str, str]] = []
        self.auth_calls = 0
        self.bearers: list[str | None] = []
        self.deleted: list[str] = []
        self.decode = lambda event: True

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/security/user/authenticate":
            self.auth_calls += 1
            expected = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
            if self.status == 401 or request.headers.get("authorization") != f"Basic {expected}":
                return httpx.Response(401, json={"title": "Unauthorized", "detail": "bad"})
            return httpx.Response(200, json={"data": {"token": JWT}, "error": 0})
        self.bearers.append(request.headers.get("authorization"))
        if path == "/":
            return httpx.Response(
                200, json={"data": {"title": "Wazuh API REST", "api_version": "4.9.2"}, "error": 0}
            )
        if request.method == "PUT" and path == "/logtest":
            body = json.loads(request.content)
            self.formats.append((body["log_format"], body["location"]))
            self.events.append(body["event"])
            self.logtest_tokens.append(body.get("token"))
            output: dict = {}
            if self.decode(body["event"]):
                name = self.decoder(body["event"]) if callable(self.decoder) else self.decoder
                output["decoder"] = {"name": name}
                if self.parent:
                    output["decoder"]["parent"] = self.parent
                if self.rule:
                    output["rule"] = {"id": self.rule, "level": 5, "description": "d"}
            return httpx.Response(
                200, json={"error": 0, "data": {"token": SESSION, "output": output}}
            )
        if request.method == "DELETE" and path.startswith("/logtest/sessions/"):
            self.deleted.append(path.rsplit("/", 1)[1])
            return httpx.Response(200, json={"error": 0, "data": {}})
        return httpx.Response(404, json={"title": "Not found"})


@pytest.fixture
def fake(monkeypatch) -> FakeWazuh:
    api = FakeWazuh()
    monkeypatch.setattr(wazuh, "TRANSPORT", httpx.MockTransport(api))
    monkeypatch.setenv("WAZUH_API_USER", USER)
    monkeypatch.setenv("WAZUH_API_PASSWORD", PASSWORD)
    return api


def _setup(tmp_path, synthlog_home, *, edit=None) -> Path:
    samples = tmp_path / "samples"
    sample_file = samples / "elastic-integrations" / "7500e656aaaaaaaa" / ELASTIC_PATH
    sample_file.parent.mkdir(parents=True)
    sample_file.write_text(SAMPLE + "\n", encoding="utf-8")
    data = yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))
    data["provenance"]["samples"] = [ELASTIC_REF, BUNDLED_REF]
    if edit:
        edit(data)
    lib = tmp_path / "lib"
    target = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    target.write_bytes(yaml.safe_dump(data, sort_keys=False).encode("utf-8"))
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(
        f"library: {lib.as_posix()}\nsamples: {samples.as_posix()}\n", encoding="utf-8"
    )
    return target


@pytest.fixture
def lib(tmp_path, synthlog_home) -> Path:
    return _setup(tmp_path, synthlog_home)


def run(*args: str):
    return runner.invoke(app, ["profile", "validate", PID, "--wazuh", URL, "--json", *args])


def _data(result) -> dict:
    return json.loads(result.stdout)


# --- profile validate --wazuh -------------------------------------------------------------


def test_decoder_match_passes_and_reuses_token_and_session(lib, fake):
    result = run()
    assert result.exit_code == 0, result.stdout + result.stderr
    wz = _data(result)["data"]["wazuh"]
    assert (
        wz["passed"]
        and wz["decoders"] == ["fortigate-firewall-v5"]
        and wz["api_version"] == "4.9.2"
    )
    assert (wz["samples_sent"], wz["samples_ok"]) == (2, 2)  # one elastic-like + one bundled
    assert (wz["rendered_sent"], wz["rendered_ok"]) == (20, 20)
    assert fake.auth_calls == 1
    assert set(fake.bearers) == {f"Bearer {JWT}"}
    assert fake.logtest_tokens[0] is None and set(fake.logtest_tokens[1:]) == {SESSION}
    assert fake.deleted == [SESSION]
    assert all(r.url.host == "wazuh.test" for r in fake.requests)
    assert set(fake.formats) == {("syslog", "synthlog")}  # the defaults


def test_pri_is_stripped_from_every_sent_line(lib, fake):
    assert run().exit_code == 0
    assert len(fake.events) == 22
    assert not any(re.match(r"^<\d{1,3}>", e) for e in fake.events)
    assert fake.events[0].startswith("date=2026-03-01 time=10:00:00")
    assert all(e.startswith("date=") for e in fake.events)


def test_text_output_summary(lib, fake):
    result = runner.invoke(app, ["profile", "validate", PID, "--wazuh", URL])
    assert result.exit_code == 0, result.stdout
    assert (
        "wazuh: 2/2 samples and 20/20 rendered decoded as fortigate-firewall-v5 (api 4.9.2)"
        in result.stdout
    )


def test_decoder_list_accepts_any_and_counts_each(tmp_path, synthlog_home, fake):
    accepted = ["fortigate-firewall-v5", "fortigate-firewall-v6"]

    def edit(data):
        data["validation"]["wazuh"]["decoder"] = accepted

    _setup(tmp_path, synthlog_home, edit=edit)
    # Like Wazuh: v5 only when devid starts with FG, v6 otherwise.
    fake.decoder = lambda event: accepted[0] if 'devid="FG' in event else accepted[1]
    fake.decode = lambda event: True
    result = run()
    assert result.exit_code == 0, result.stdout + result.stderr
    wz = _data(result)["data"]["wazuh"]
    assert wz["decoders"] == accepted
    assert sum(wz["decoded_by"].values()) == wz["samples_sent"] + wz["rendered_sent"]
    assert all(x["matched"] in accepted for x in wz["lines"])
    text = runner.invoke(app, ["profile", "validate", PID, "--wazuh", URL])
    assert "rendered decoded as fortigate-firewall-v5 or fortigate-firewall-v6" in text.stdout
    assert "  by decoder: fortigate-firewall-v5 " in text.stdout
    fake.decoder = "fortigate-firewall-v3"
    bad = runner.invoke(app, ["profile", "validate", PID, "--wazuh", URL])
    assert bad.exit_code == 1
    assert "expected decoder one of fortigate-firewall-v5, fortigate-firewall-v6" in bad.stderr


def test_parent_decoder_counts_as_match(lib, fake):
    fake.decoder, fake.parent = "fortigate-child", "fortigate-firewall-v5"
    assert run().exit_code == 0


def test_decoder_mismatch_exits_1_with_details(lib, fake):
    fake.decoder = "some-other-decoder"
    result = run()
    assert result.exit_code == 1
    doc = _data(result)
    assert "wazuh check failed" in doc["error"]["message"]
    wz = doc["data"]["wazuh"]
    assert not wz["passed"] and wz["rendered_ok"] == 0
    first = wz["lines"][0]
    assert first["decoder"] == "some-other-decoder" and first["ok"] is False
    assert "fortigate-firewall-v5" in first["problem"]
    text = runner.invoke(app, ["profile", "validate", PID, "--wazuh", URL])
    assert text.exit_code == 1 and "expected decoder fortigate-firewall-v5" in text.stderr


def test_samples_that_do_not_decode_fail_the_check(lib, fake):
    fake.decode = lambda event: "devname" not in event or "FGT-A" not in event
    result = run()
    assert result.exit_code == 1
    wz = _data(result)["data"]["wazuh"]
    assert wz["samples_ok"] < wz["samples_sent"]
    assert any(
        x["source"] == "sample" and not x["ok"] and x["decoder"] is None for x in wz["lines"]
    )


def test_rule_expectation_checked_for_rendered_lines(tmp_path, synthlog_home, fake):
    def edit(data):
        name = data["event_types"][0]["name"]
        data["validation"]["wazuh"]["rules"] = {name: "4001"}

    _setup(tmp_path, synthlog_home, edit=edit)
    fake.rule = "9999"
    result = run()
    assert result.exit_code == 1
    problems = [x["problem"] for x in _data(result)["data"]["wazuh"]["lines"] if x["problem"]]
    assert problems and all("expected rule 4001, got 9999" in p for p in problems)
    fake.rule = "4001"
    assert run().exit_code == 0


def test_profile_without_wazuh_expectation_exits_2(tmp_path, synthlog_home, fake):
    _setup(tmp_path, synthlog_home, edit=lambda d: d.pop("validation"))
    result = run()
    assert result.exit_code == 2
    assert "validation.wazuh" in _data(result)["error"]["message"]
    assert fake.requests == []


def test_shape_failure_stops_before_any_request(tmp_path, synthlog_home, fake):
    _setup(tmp_path, synthlog_home, edit=lambda d: d["provenance"].update(select={"subtype": "x"}))
    assert run().exit_code == 1
    assert fake.requests == []


def test_mark_only_after_wazuh_passes(tmp_path, synthlog_home, fake):
    target = _setup(tmp_path, synthlog_home, edit=lambda d: d.update(status="draft"))
    fake.decoder = "other"
    assert run("--mark").exit_code == 1
    assert "status: draft" in target.read_text(encoding="utf-8")
    fake.decoder = "fortigate-firewall-v5"
    assert run("--mark").exit_code == 0
    assert "status: validated" in target.read_text(encoding="utf-8")


def test_401_exits_3(lib, fake):
    fake.status = 401
    result = run()
    assert result.exit_code == 3
    assert "authentication failed (401)" in _data(result)["error"]["message"]


def test_connection_error_exits_3(lib, monkeypatch):
    def refuse(request):
        raise httpx.ConnectError("[Errno 111] connection refused", request=request)

    monkeypatch.setattr(wazuh, "TRANSPORT", httpx.MockTransport(refuse))
    monkeypatch.setenv("WAZUH_API_USER", USER)
    monkeypatch.setenv("WAZUH_API_PASSWORD", PASSWORD)
    result = run()
    assert result.exit_code == 3
    assert "cannot reach https://wazuh.test:55000" in _data(result)["error"]["message"]


def test_tls_failure_hints_at_ca_cert_and_insecure(lib, monkeypatch):
    def bad_cert(request):
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] self-signed", request=request)

    monkeypatch.setattr(wazuh, "TRANSPORT", httpx.MockTransport(bad_cert))
    monkeypatch.setenv("WAZUH_API_USER", USER)
    monkeypatch.setenv("WAZUH_API_PASSWORD", PASSWORD)
    message = _data(run())["error"]["message"]
    assert "--ca-cert" in message and "--insecure" in message


def test_api_error_body_exits_3(lib, monkeypatch):
    def handler(request):
        if request.url.path.endswith("authenticate"):
            return httpx.Response(200, json={"data": {"token": JWT}, "error": 0})
        return httpx.Response(200, json={"error": 1, "message": "logtest is disabled"})

    monkeypatch.setattr(wazuh, "TRANSPORT", httpx.MockTransport(handler))
    monkeypatch.setenv("WAZUH_API_USER", USER)
    monkeypatch.setenv("WAZUH_API_PASSWORD", PASSWORD)
    result = run()
    assert result.exit_code == 3
    assert "logtest is disabled" in _data(result)["error"]["message"]


@pytest.mark.parametrize("missing", ["WAZUH_API_USER", "WAZUH_API_PASSWORD"])
def test_missing_credentials_exit_2(lib, fake, monkeypatch, missing):
    monkeypatch.delenv(missing)
    result = run()
    assert result.exit_code == 2
    assert missing in _data(result)["error"]["message"]
    assert fake.requests == []


def test_ca_cert_with_insecure_exits_2(lib, fake, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("x", encoding="utf-8")
    result = run("--ca-cert", str(ca), "--insecure")
    assert result.exit_code == 2 and "cannot be used together" in _data(result)["error"]["message"]


def test_flags_without_wazuh_exit_2(lib):
    result = runner.invoke(app, ["profile", "validate", PID, "--insecure", "--json"])
    assert result.exit_code == 2


def test_missing_ca_cert_file_exits_2(lib, fake, tmp_path):
    assert run("--ca-cert", str(tmp_path / "nope.pem")).exit_code == 2


def test_insecure_adds_warning(lib, fake):
    result = run("--insecure")
    assert result.exit_code == 0
    data = _data(result)["data"]
    assert data["wazuh"]["insecure"] is True
    assert any("--insecure" in w for w in data["warnings"])
    text = runner.invoke(app, ["profile", "validate", PID, "--wazuh", URL, "--insecure"])
    assert "warning: TLS certificate verification is disabled" in text.stdout


def test_url_with_credentials_rejected_without_echo(lib, fake):
    result = run_with_url("https://bob:s3cretpw@wazuh.test:55000")
    assert result.exit_code == 2
    assert "s3cretpw" not in result.stdout + result.stderr


def run_with_url(url: str):
    return runner.invoke(app, ["profile", "validate", PID, "--wazuh", url, "--json"])


def test_default_run_without_wazuh_unchanged(lib):
    result = runner.invoke(app, ["profile", "validate", PID, "--json"])
    assert result.exit_code == 0
    assert _data(result)["data"]["wazuh"] is None


# --- credentials never leak --------------------------------------------------------------


def _secrets_absent(result) -> None:
    out = result.stdout + result.stderr
    for secret in (
        USER,
        PASSWORD,
        JWT,
        SESSION,
        base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode(),
    ):
        assert secret not in out


def test_credentials_never_printed(lib, fake, monkeypatch):
    for flags in ([], ["--json"], ["--insecure"]):
        _secrets_absent(runner.invoke(app, ["profile", "validate", PID, "--wazuh", URL, *flags]))
    fake.decoder = "other"  # failure path
    for flags in ([], ["--json"]):
        _secrets_absent(runner.invoke(app, ["profile", "validate", PID, "--wazuh", URL, *flags]))
    fake.status = 401
    for flags in ([], ["--json"]):
        _secrets_absent(runner.invoke(app, ["profile", "validate", PID, "--wazuh", URL, *flags]))
    for flags in ([], ["--json"]):
        _secrets_absent(runner.invoke(app, ["doctor", "--wazuh", URL, *flags]))


def test_server_echoing_secrets_is_scrubbed(lib, monkeypatch):
    def handler(request):
        if request.url.path.endswith("authenticate"):
            return httpx.Response(200, json={"data": {"token": JWT}, "error": 0})
        return httpx.Response(500, json={"detail": f"boom for {USER} {PASSWORD} {JWT}"})

    monkeypatch.setattr(wazuh, "TRANSPORT", httpx.MockTransport(handler))
    monkeypatch.setenv("WAZUH_API_USER", USER)
    monkeypatch.setenv("WAZUH_API_PASSWORD", PASSWORD)
    result = run()
    assert result.exit_code == 3
    _secrets_absent(result)


def test_client_repr_hides_credentials():
    client = wazuh.WazuhClient(URL, USER, PASSWORD, transport=httpx.MockTransport(FakeWazuh()))
    assert USER not in repr(client) and PASSWORD not in repr(client)
    client.close()


# --- doctor ---------------------------------------------------------------------------------


def test_doctor_without_wazuh_exits_0():
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 0
    assert _data(result)["data"]["passed"] is True


def test_doctor_success(fake):
    result = runner.invoke(app, ["doctor", "--wazuh", URL, "--json"])
    assert result.exit_code == 0, result.stdout
    checks = {c["name"]: c for c in _data(result)["data"]["checks"]}
    assert all(c["ok"] for c in checks.values())
    assert "4.9.2" in checks["api"]["detail"]
    assert fake.events == ["synthlog doctor test"] and fake.deleted == [SESSION]
    text = runner.invoke(app, ["doctor", "--wazuh", URL])
    assert "ok: api: reachable and authenticated (api 4.9.2)" in text.stdout


def test_doctor_auth_failure_exits_3(fake):
    fake.status = 401
    result = runner.invoke(app, ["doctor", "--wazuh", URL, "--json"])
    assert result.exit_code == 3
    doc = _data(result)
    assert any(c["name"] == "api" and not c["ok"] for c in doc["data"]["checks"])
    text = runner.invoke(app, ["doctor", "--wazuh", URL])
    assert "FAIL: api: Wazuh API authentication failed (401)" in text.stderr


def test_doctor_logtest_failure_exits_3(fake):
    fake.status = None
    original = fake.__call__

    def handler(request):
        if request.method == "PUT":
            return httpx.Response(200, json={"error": 1, "message": "logtest down"})
        return original(request)

    wazuh.TRANSPORT = httpx.MockTransport(handler)
    try:
        result = runner.invoke(app, ["doctor", "--wazuh", URL, "--json"])
    finally:
        wazuh.TRANSPORT = None
    assert result.exit_code == 3
    assert any(c["name"] == "logtest" and not c["ok"] for c in _data(result)["data"]["checks"])


def test_doctor_missing_credentials_exits_2(monkeypatch):
    monkeypatch.delenv("WAZUH_API_USER", raising=False)
    monkeypatch.delenv("WAZUH_API_PASSWORD", raising=False)
    result = runner.invoke(app, ["doctor", "--wazuh", URL, "--json"])
    assert result.exit_code == 2
    message = _data(result)["error"]["message"]
    assert "WAZUH_API_USER" in message and "WAZUH_API_PASSWORD" in message
