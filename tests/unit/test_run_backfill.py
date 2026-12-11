"""`synthlog run --mode backfill`."""

from __future__ import annotations

import json
import shutil
import socket
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.profiles import loader
from synthlog.scenario.schema import Scenario
from synthlog.scenario.timeline import MAX_GAP, build_timeline
from synthlog.validate.parsers import envelope
from synthlog.validate.parsers.csv import parse_csv
from synthlog.validate.parsers.kv import parse_kv

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "examples" / "workspaces" / "examplecorp"
LIBRARY = ROOT / "profiles"
RUN_ID = "log4shell-dmz-20261130T070000Z"
CVE = "CVE-2021-44228"
FGT_ID = 51006  # the FortiGate IPS signature id of Log4Shell
runner = CliRunner()


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    """A copy of the example workspace, so runs never land in examples/."""
    folder = tmp_path / "ws"
    shutil.copytree(EXAMPLE, folder, ignore=shutil.ignore_patterns("runs"))
    return folder


def run_cli(ws: Path, *args: str) -> Any:
    return runner.invoke(app, ["--workspace", str(ws), "run", "log4shell-dmz", *args])


def bundle_of(ws: Path, name: str = RUN_ID) -> Path:
    return ws / "runs" / name


def _all_manifest(bundle: Path) -> list[dict[str, Any]]:
    text = (bundle / "manifest.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


def manifest_of(bundle: Path) -> list[dict[str, Any]]:
    """The manifest without background noise (it has its own tests in test_background)."""
    return [m for m in _all_manifest(bundle) if m["label"] != "background"]


def _device_lines(bundle: Path, name: str) -> list[str]:
    """Log lines of a device without those the manifest labels `background`, in file order."""
    path = bundle / "logs" / name
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    device = name.removesuffix(".log")
    labels = [m["label"] for m in _all_manifest(bundle) if m["device"] == device]
    assert len(labels) == len(lines)
    return [line for line, label in zip(lines, labels, strict=True) if label != "background"]


def log_lines(bundle: Path) -> dict[str, list[str]]:
    """Log lines per device, without background noise."""
    return {
        path.name: _device_lines(bundle, path.name)
        for path in sorted((bundle / "logs").glob("*.log"))
    }


def _profile(relative: str):
    return loader.load_file(LIBRARY / relative)


def _fortigate(line: str) -> dict[str, str]:
    profile = _profile("fortinet/fortigate/utm_ips.yaml")
    split = envelope.split(line)
    return {p.key: p.value for p in parse_kv(split.body, profile.format.body)}


def _panos(line: str) -> dict[str, str]:
    profile = _profile("panw/panos/threat.yaml")
    split = envelope.split(line)
    cells = parse_csv(split.body, profile.format.body)
    columns = [f for f in profile.fields if not f.internal]
    assert len(cells) == len(columns)
    return {f.name: c.value for f, c in zip(columns, cells, strict=True)}


def _offset(text: str) -> timedelta:
    sign = -1 if text[0] == "-" else 1
    return sign * timedelta(hours=int(text[1:3]), minutes=int(text[3:5]))


# -- one exploit, two firewalls --------------------------------------------------------------------


def test_one_exploit_gives_fortigate_and_panos_ips_logs_that_agree(ws):
    result = run_cli(ws)
    assert result.exit_code == 0, result.output
    bundle = bundle_of(ws)
    logs = log_lines(bundle)
    assert len(logs["fgt-dc-01.log"]) == 1
    assert len(logs["pa-dc.log"]) == 1
    fgt = _fortigate(logs["fgt-dc-01.log"][0])
    pan = _panos(logs["pa-dc.log"][0])

    # each vendor names the signature in its own way
    assert fgt["type"] == "utm" and fgt["subtype"] == "ips"
    assert int(fgt["attackid"]) == FGT_ID
    assert fgt["attack"] == "Apache.Log4j.Error.Log.Remote.Code.Execution"
    assert fgt["ref"].endswith(f"VID{FGT_ID}")
    panos_pool = _profile("panw/panos/threat.yaml").pools["threats"]
    entry = next(i for i in panos_pool if (i.model_extra or {}).get("cve") == CVE)
    pan_extra = entry.model_extra or {}
    assert pan["threat_id"] == pan_extra["threatid"]
    assert pan["threat_id"].endswith(f"({pan_extra['id']})")
    assert (pan["type"], pan["subtype"]) == ("THREAT", "vulnerability")
    assert pan_extra["id"] != FGT_ID  # two vendors, two ids

    # the same traffic
    assert fgt["srcip"] == pan["src_ip"] == "203.0.113.77"
    assert fgt["dstip"] == pan["dst_ip"] == "10.10.50.20"  # host portal
    assert fgt["dstport"] == pan["dst_port"] == "80"
    assert fgt["srcport"] == pan["src_port"]
    assert 32768 <= int(fgt["srcport"]) <= 60999
    # the same request: FortiGate writes host and path apart, PAN-OS as one host/path value
    assert fgt["url"] == "/api/v1/login" and fgt["hostname"] == "portal.example.com"
    assert pan["misc"] == "portal.example.com/api/v1/login"
    assert fgt["action"] == "detected" and pan["action"] == "alert"

    # the same moment: FortiGate writes local date, time and its offset; PAN-OS local times
    local = datetime.fromisoformat(f"{fgt['date']}T{fgt['time']}")
    utc = local - _offset(fgt["tz"])
    expected = datetime(2026, 11, 30, 7, 5, 12)  # start + at (+00:05:12)
    assert utc == expected
    assert int(fgt["eventtime"]) // 10**9 == int(utc.replace(tzinfo=UTC).timestamp())
    for column in ("receive_time", "generated_time", "logged_time"):
        assert pan[column] == f"{fgt['date'].replace('-', '/')} {fgt['time']}"
    manifest = manifest_of(bundle)
    stamps = {m["timestamp"] for m in manifest if m["step"] == "s1-exploit"}
    assert stamps == {"2026-11-30T07:05:12.000000Z"}


def test_manifest_has_one_line_per_log_line_with_the_fields(ws):
    assert run_cli(ws).exit_code == 0
    bundle = bundle_of(ws)
    full = _all_manifest(bundle)
    on_disk = {
        path.name: path.read_text(encoding="utf-8").splitlines()
        for path in (bundle / "logs").glob("*.log")
    }
    assert len(full) == sum(len(lines) for lines in on_disk.values())
    assert [m["id"] for m in full] == [f"evt-{i:06d}" for i in range(1, len(full) + 1)]
    manifest = manifest_of(bundle)  # steps and red herrings; background has its own tests
    logs = log_lines(bundle)
    assert len(manifest) == sum(len(lines) for lines in logs.values()) == 7
    ids = [m["id"] for m in manifest]
    assert ids == sorted(ids) and len(set(ids)) == 7
    assert {m["device"] for m in manifest} == {name.removesuffix(".log") for name in logs}
    for line in manifest:
        assert {
            "id",
            "timestamp",
            "device",
            "observer",
            "profile",
            "event_type",
            "activity",
            "activity_index",
            "step",
            "label",
            "mitre",
            "expect",
        } <= line.keys()
    exploit = [m for m in manifest if m["step"] == "s1-exploit"]
    assert {m["device"] for m in exploit} == {"fgt-dc-01", "pa-dc"}
    assert all(m["activity"] == "net.exploit" and m["mitre"] == ["T1190"] for m in exploit)
    assert all(m["label"] == "attack" for m in exploit)
    macro = next(m for m in manifest if m["step"] == "s2-macro-powershell")
    assert macro["mitre"] == ["T1059.001", "T1027"]
    assert macro["expect"] == [
        {"siem": "wazuh", "rule_id": "<rule-id>", "note": "rule expected to fire"}
    ]
    assert macro["observer"] == "FIN-LT-0231/sysmon"
    alert = next(m for m in manifest if m["observer"] == "FIN-LT-0231/vision_one")
    assert (alert["step"], alert["label"], alert["activity"]) == (
        "s2-macro-powershell",
        "attack",
        "host.process",
    )
    assert alert["profile"] == "trendmicro.vision_one.alert"
    stamps = [m["timestamp"] for m in manifest]
    assert stamps == sorted(stamps)


def test_red_herring_lines_are_benign_and_spaced(ws):
    assert run_cli(ws).exit_code == 0
    bundle = bundle_of(ws)
    herring = [m for m in manifest_of(bundle) if m["step"] == "rh-1"]
    assert len(herring) == 3
    assert {m["label"] for m in herring} == {"benign"}
    assert [m["occurrence"] for m in herring] == [0, 1, 2]
    assert herring[0]["timestamp"] == "2026-11-30T08:10:00.000000Z"
    times = [datetime.fromisoformat(m["timestamp"]) for m in herring]
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:], strict=False)]
    assert all(1 <= gap <= MAX_GAP for gap in gaps)
    lines = log_lines(bundle)["FIN-LT-0231.windows_security.log"]
    assert len(lines) == 3
    assert all("<EventID>4625</EventID>" in line for line in lines)
    assert all("TargetUserName'>finance.user01<" in line for line in lines)
    assert all("TargetDomainName'>EXAMPLECORP<" in line for line in lines)


def test_host_events_use_the_environment_host_and_user(ws):
    assert run_cli(ws).exit_code == 0
    lines = log_lines(bundle_of(ws))
    security = lines["FIN-LT-0231.windows_security.log"][0]
    assert "<Computer>FIN-LT-0231.corp.example.com</Computer>" in security
    sysmon = lines["FIN-LT-0231.sysmon.log"][0]
    assert "<Computer>FIN-LT-0231.corp.example.com</Computer>" in sysmon
    assert "powershell.exe" in sysmon.lower()


# -- the bundle ---------------------------------------------------------------------------


def test_bundle_holds_the_four_files_and_run_json_fields(ws):
    result = run_cli(ws, "--json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)["data"]
    assert data["run_id"] == RUN_ID and data["events"] == 2647 and data["mode"] == "backfill"
    assert data["background_events"] == 2640 and data["background_skipped"] == 0
    bundle = bundle_of(ws)
    assert {p.name for p in bundle.iterdir()} == {
        "logs",
        "manifest.jsonl",
        "scenario.resolved.yaml",
        "run.json",
        "GROUND_TRUTH.md",
    }
    record = json.loads((bundle / "run.json").read_text(encoding="utf-8"))
    assert record["seed"] == 42 and record["mode"] == "backfill" and record["kind"] == "scenario"
    assert record["synthlog_version"]
    ids = {p["id"] for p in record["profiles"]}
    assert {"fortinet.fortigate.utm_ips", "panw.panos.threat"} <= ids
    assert all(len(p["sha256"]) == 64 and p["revision"] >= 1 for p in record["profiles"])
    counts = record["counts"]
    assert counts["total"] == 2647 and counts["by_label"]["background"] == 2640
    assert counts["by_device"]["fgt-dc-01"] == 2401  # the exploit and 2400 background lines
    assert counts["by_step"] == {"s1-exploit": 2, "s2-macro-powershell": 2, "rh-1": 3}
    assert record["background"]["events"] == 2640
    assert [b["activity"] for b in record["background"]["items"]] == [
        "net.connection",
        "auth.logon",
    ]
    assert not any(w.startswith("background") for w in record["warnings"])
    assert record["sink"] == {"type": "file", "target": "logs"}
    resolved = yaml.safe_load((bundle / "scenario.resolved.yaml").read_text(encoding="utf-8"))
    assert resolved["scenario"]["id"] == "log4shell-dmz" and resolved["scenario"]["seed"] == 42
    assert {h["name"] for h in resolved["environment"]["hosts"]} == {"FIN-LT-0231", "portal"}
    Scenario.model_validate(resolved["scenario"])  # the resolved scenario is a scenario again


def test_background_is_generated_and_summarised_in_the_output(ws):
    result = run_cli(ws)
    assert result.exit_code == 0
    assert "events: 2647" in result.output
    assert "not generated yet" not in result.output
    manifest = _all_manifest(bundle_of(ws))
    assert sum(m["label"] == "background" for m in manifest) == 2640


def test_same_scenario_and_seed_give_a_byte_identical_bundle(tmp_path):
    folders = []
    for name in ("a", "b"):
        folder = tmp_path / name
        shutil.copytree(EXAMPLE, folder, ignore=shutil.ignore_patterns("runs"))
        assert run_cli(folder).exit_code == 0
        folders.append(bundle_of(folder))
    first, second = folders

    def files(folder: Path) -> list[str]:
        return sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())

    names = files(first)
    assert names == files(second)
    for name in names:
        a, b = ((f / name).read_bytes() for f in folders)
        if name == "run.json":
            a, b = (
                json.dumps({k: v for k, v in json.loads(x).items() if k != "run_at"})
                for x in (a, b)
            )
        assert a == b, name


def test_a_second_run_gets_its_own_folder_and_other_seed_changes_lines(ws):
    assert run_cli(ws).exit_code == 0
    assert run_cli(ws, "--seed", "7").exit_code == 0
    first, second = bundle_of(ws), bundle_of(ws, RUN_ID + "-2")
    assert json.loads((second / "run.json").read_text(encoding="utf-8"))["seed"] == 7
    a = log_lines(first)["fgt-dc-01.log"][0]
    b = log_lines(second)["fgt-dc-01.log"][0]
    assert a != b
    assert _fortigate(a)["attackid"] == _fortigate(b)["attackid"]  # the signature is by CVE


def test_timeline_spacing_is_seeded_per_moment():
    start = datetime(2026, 11, 30, 7, 0, tzinfo=UTC)
    scenario = Scenario.model_validate(
        {
            "id": "t",
            "environment": "e",
            "start": start.isoformat(),
            "duration": "1h",
            "steps": [
                {
                    "id": "a",
                    "at": "+00:10:00",
                    "activities": [
                        {"type": "auth.logon", "host": "h", "user": "u", "count": 4},
                        {"type": "auth.logon", "host": "h", "user": "v"},
                    ],
                },
                {
                    "id": "b",
                    "at": "+00:09:00",
                    "activities": [{"type": "auth.logon", "host": "h", "user": "u"}],
                },
            ],
        }
    )
    items = build_timeline(scenario, 1)
    assert [i.step for i in items] == ["b", "a", "a", "a", "a", "a"]
    assert items[0].time == start + timedelta(minutes=9)
    assert items[1].time == start + timedelta(minutes=10)
    steps = [i.time for i in items[1:]]
    gaps = [(y - x).total_seconds() for x, y in zip(steps, steps[1:], strict=False)]
    assert all(1 <= gap <= MAX_GAP for gap in gaps)
    assert build_timeline(scenario, 1) == items
    assert [i.time for i in build_timeline(scenario, 2)] != [i.time for i in items]
    # another moment's gaps do not depend on this one
    assert [i.time for i in items if i.step == "a"] == [
        i.time for i in build_timeline(scenario, 1) if i.step == "a"
    ]


# -- pools, sinks, errors -----------------------------------------------------------------


def _scenario_with_cve(ws: Path, cve: str) -> None:
    path = ws / "scenarios" / "log4shell-dmz.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace(CVE, cve), encoding="utf-8")


def test_cve_without_pool_entry_warns_and_falls_back(ws):
    _scenario_with_cve(ws, "CVE-2099-0001")
    result = run_cli(ws)
    assert result.exit_code == 0, result.output
    assert "CVE-2099-0001 has no entry in pool" in result.output
    lines = log_lines(bundle_of(ws))
    fgt = _fortigate(lines["fgt-dc-01.log"][0])
    assert fgt["srcip"] == "203.0.113.77"
    assert fgt["attackid"] == ""  # the profile's own fallback: an empty signature


def test_synthetic_pool_entry_is_tallied_in_run_json(ws, tmp_path):
    """A workspace override whose Log4Shell entry is synthetic is counted, per entry."""
    source = LIBRARY / "fortinet" / "fortigate" / "utm_ips.yaml"
    text = source.read_text(encoding="utf-8")
    assert "    - cve: CVE-2021-44228\n" in text
    override = text.replace(
        "      verified: true\n      source: synthlog:samples/fortinet_fortigate/log/"
        "utm-ips-log4shell.log\n",
        "      verified: false\n      synthetic: true\n      source: synthetic\n",
        1,
    )
    assert override != text
    target = ws / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(override, encoding="utf-8")
    result = run_cli(ws, "--allow-draft", "--json")
    assert result.exit_code == 0, result.output
    record = json.loads((bundle_of(ws) / "run.json").read_text(encoding="utf-8"))
    assert record["synthetic"]["events"] == 1
    assert record["synthetic"]["by_source"] == {"fortinet.fortigate.utm_ips": 1}
    manifest = [m for m in manifest_of(bundle_of(ws)) if m["device"] == "fgt-dc-01"]
    assert manifest[0]["synthetic"]


class Tcp:
    """A syslog TCP listener that accepts every connection the sink opens (newline framing).

    TCP rather than UDP: a backfill sends as fast as it can, and a busy CI runner drops
    loopback datagrams, so a UDP count would be flaky.
    """

    def __init__(self) -> None:
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(8)
        self.server.settimeout(0.2)
        self.port = self.server.getsockname()[1]
        self.chunks: list[bytes] = []
        self._readers: list[threading.Thread] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            reader = threading.Thread(target=self._read, args=(conn,), daemon=True)
            reader.start()
            self._readers.append(reader)

    def _read(self, conn: socket.socket) -> None:
        with conn:
            while chunk := conn.recv(65536):
                self.chunks.append(chunk)

    def stop(self) -> list[bytes]:
        self._stop.set()
        self._thread.join(timeout=5)
        for reader in self._readers:
            reader.join(timeout=10)  # ends when the sink closes its connection
        self.server.close()
        return [line for line in b"".join(self.chunks).split(b"\n") if line]


def test_syslog_sink_sends_log_lines_only_and_the_bundle_stays_local(ws):
    listener = Tcp()
    try:
        result = run_cli(ws, "--out", f"syslog://127.0.0.1:{listener.port}?proto=tcp")
        assert result.exit_code == 0, result.output
    finally:
        lines = listener.stop()
    assert len(lines) == 2647  # steps, red herrings and background
    text = b"\n".join(lines).decode("utf-8")
    assert "evt-000001" not in text and "s1-exploit" not in text and "T1190" not in text
    assert "background" not in text and "benign" not in text
    bundle = bundle_of(ws)
    assert not (bundle / "logs").exists()
    assert len(_all_manifest(bundle)) == 2647
    assert len(manifest_of(bundle)) == 7
    record = json.loads((bundle / "run.json").read_text(encoding="utf-8"))
    assert record["sink"]["type"] == "syslog"


def test_explicit_file_folder_takes_the_logs(ws, tmp_path):
    target = tmp_path / "elsewhere"
    assert run_cli(ws, "--out", f"file:{target.as_posix()}").exit_code == 0
    assert (target / "fgt-dc-01.log").is_file()
    assert not (bundle_of(ws) / "logs").exists()


def test_unknown_mode_is_an_input_error(ws):
    assert run_cli(ws, "--mode", "fast").exit_code == 2


def test_unknown_scenario_exits_2(ws):
    result = runner.invoke(app, ["--workspace", str(ws), "run", "nothing", "--json"])
    assert result.exit_code == 2
    assert json.loads(result.output)["error"]["code"] == 2
    assert not (ws / "runs").exists()


def test_invalid_sink_exits_2_and_writes_nothing(ws):
    result = run_cli(ws, "--out", "ftp://x")
    assert result.exit_code == 2
    assert not (ws / "runs").exists()


def test_unknown_host_in_the_scenario_exits_1_with_a_path(ws):
    path = ws / "scenarios" / "log4shell-dmz.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace("host:portal", "host:nope"))
    result = run_cli(ws)
    assert result.exit_code == 1
    assert "nope" in result.output
    assert not (ws / "runs").exists()


def test_examples_workspace_is_left_clean():
    assert not (EXAMPLE / "runs").exists() or not list((EXAMPLE / "runs").iterdir())
