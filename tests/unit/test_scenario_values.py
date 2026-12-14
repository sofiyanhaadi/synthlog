"""A scenario's own values (account, path, program, volume) show up in the logs of Mode 2."""

from __future__ import annotations

import json
import random
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from synthlog.models.environment import EnvironmentFile
from synthlog.pipeline.activity import connection
from synthlog.pipeline.process_info import FILES, process_info
from synthlog.profiles.loader import load_file
from synthlog.profiles.schema import Profile
from synthlog.render.engine import Engine
from synthlog.scenario.activity import Activity, HostProcess, NetConnection
from synthlog.scenario.context import ScenarioContext
from synthlog.scenario.router import Router

PROFILES = Path(__file__).parents[2] / "profiles"
SECURITY = load_file(PROFILES / "microsoft" / "windows" / "security.yaml")
SYSMON = load_file(PROFILES / "microsoft" / "windows" / "sysmon.yaml")
FORTIGATE = load_file(PROFILES / "fortinet" / "fortigate" / "traffic.yaml")
PANOS = load_file(PROFILES / "panw" / "panos" / "traffic.yaml")
START = datetime(2026, 11, 30, 7, tzinfo=UTC)
AGENTS = ["windows_security", "sysmon"]
SYSTEM32 = "C:\\Windows\\System32\\"


def _environment(family: str = "fortinet.fortigate") -> EnvironmentFile:
    return EnvironmentFile.model_validate(
        {
            "org": {"name": "ExampleCorp", "ad_domain": "EXAMPLECORP"},
            "segments": [
                {"name": "internet", "cidr": "203.0.113.0/24", "external": True},
                {"name": "servers", "cidr": "10.30.0.0/24"},
            ],
            "users": [{"name": "it.admin", "privileged": True}, {"name": "finance.user01"}],
            "hosts": [
                {"name": "DC-01", "ip": "10.30.0.10", "owner": "it.admin", "role": "dc"},
                {"name": "FS-01", "ip": "10.30.0.30", "owner": "finance.user01"},
                {"name": "KIOSK", "ip": "10.30.0.40"},
            ],
            "devices": [
                {
                    "id": "fw",
                    "profile_family": family,
                    "hostname": "FW-01",
                    "interfaces": {
                        "port1": {"segment": "internet", "role": "wan", "zone": "untrust"},
                        "port2": {"segment": "servers", "role": "lan", "zone": "trust"},
                    },
                }
            ],
        }
    )


def _with_agents() -> EnvironmentFile:
    env = _environment()
    hosts = [h.model_copy(update={"agents": AGENTS}) for h in env.hosts]
    return env.model_copy(update={"hosts": hosts})


def _events(profile: Profile, **activity: Any) -> list[dict[str, str]]:
    """The `Data` values of every event `profile` writes for one activity on a host."""
    env = _with_agents()
    context = ScenarioContext(env, 1, START)
    act = TypeAdapter(Activity).validate_python(activity)
    host = next(h for h in env.hosts if h.name == activity["host"])
    out = []
    for obs in Router(env, [profile]).route(act).observations:
        engine = Engine(profile, random.Random(1))
        subject = getattr(act, "user", None) or getattr(act, "actor", None)
        host_ctx, user_ctx = context.host_and_user(host, subject)
        line = engine.render(
            context.host_device(host, obs.agent, profile),
            context.activity(act, obs.outcome, "k"),
            START,
            host=host_ctx,
            user=user_ctx,
            plan=engine.variant(obs.event_type, obs.set),
        ).line
        event_id = re.search(r"<EventID>(\d+)<", line)
        assert event_id
        data = dict(re.findall(r"<Data Name='(\w+)'>([^<]*)<", line))
        out.append({"id": event_id[1], **data})
    return out


def _traffic(profile: Profile, family: str, **activity: Any) -> str:
    env = _environment(family)
    context = ScenarioContext(env, 1, START)
    conn = NetConnection.model_validate({"type": "net.connection", **activity})
    [obs] = Router(env, [profile]).route(conn).observations
    values = context.activity(conn, obs.outcome, "k")
    values.update(context.interfaces(env.devices[0], values))
    values.update(context.connection(env.devices[0], values, "k"))
    engine = Engine(profile, random.Random(1))
    plan = engine.variant(obs.event_type, obs.set)
    return engine.render(context.device(env.devices[0], profile), values, START, plan=plan).line


# --- Windows Security ----------------------------------------------------------------------------


def test_created_account_is_the_one_of_the_scenario():
    change = {"type": "account.change", "actor": "it.admin", "target": "backup_DA"}
    [on_dc] = _events(SECURITY, host="DC-01", **change)
    assert on_dc["id"] == "4720"
    assert on_dc["TargetUserName"] == on_dc["SamAccountName"] == "backup_DA"
    assert (on_dc["SubjectUserName"], on_dc["TargetDomainName"]) == ("it.admin", "EXAMPLECORP")
    # on a server that is no domain controller it is a local account
    [local] = _events(SECURITY, host="FS-01", **change)
    assert local["TargetDomainName"] == "FS-01"
    assert local["TargetSid"].rsplit("-", 1)[0] != on_dc["TargetSid"].rsplit("-", 1)[0]


def test_a_created_domain_account_keeps_its_sid_at_logon():
    [created] = _events(
        SECURITY, type="account.change", host="DC-01", actor="it.admin", target="backup_DA"
    )
    logon, special = _events(
        SECURITY, type="auth.logon", host="FS-01", user="backup_DA", privileged=True
    )
    assert (logon["id"], special["id"]) == ("4624", "4672")
    assert logon["TargetUserSid"] == special["SubjectUserSid"] == created["TargetSid"]
    assert special["SubjectUserName"] == "backup_DA"


def test_unknown_user_logon_names_the_user_of_the_scenario():
    [event] = _events(
        SECURITY,
        type="auth.logon",
        host="FS-01",
        user="nosuch",
        outcome="failure",
        reason="unknown_user",
    )
    assert (event["id"], event["TargetUserName"]) == ("4625", "nosuch")


def test_built_in_administrator_has_rid_500():
    context = ScenarioContext(_environment(), 1, START)
    assert context.user_context("Administrator")["sid"].endswith("-500")


# --- Sysmon --------------------------------------------------------------------------------------


def test_file_create_has_the_path_and_user_of_the_scenario():
    dump = {"type": "host.file", "host": "DC-01", "process": SYSTEM32 + "rundll32.exe"}
    [event] = _events(SYSMON, path="C:\\Windows\\Temp\\lsass.dmp", user="backup_DA", **dump)
    assert event["id"] == "11"
    assert event["TargetFilename"] == "C:\\Windows\\Temp\\lsass.dmp"
    assert event["User"] == "EXAMPLECORP\\backup_DA"
    assert _events(SYSMON, path="C:\\Temp\\a.txt", action="delete", **dump) == []


def test_a_windows_program_has_its_original_file_name():
    [event] = _events(
        SYSMON, type="host.process", host="FS-01", image=SYSTEM32 + "nltest.exe", command_line="x"
    )
    assert event["OriginalFileName"] == "nltestrk.exe"
    assert event["Company"] == "Microsoft Corporation"


def test_a_program_that_only_has_a_windows_name_has_no_version_information():
    fake = process_info("C:\\Users\\finance.user01\\AppData\\Local\\Temp\\consent.exe")
    assert set(fake.values()) == {"-"}
    assert process_info("c:/windows/syswow64/CMD.EXE")["file.original_file_name"] == "Cmd.Exe"


def test_a_scenario_can_state_the_version_information_of_a_renamed_tool():
    [event] = _events(
        SYSMON,
        type="host.process",
        host="FS-01",
        image="C:\\ProgramData\\svc.exe",
        command_line="svc.exe copy",
        file_info={"original_file_name": "rclone.exe"},
    )
    assert (event["OriginalFileName"], event["Company"]) == ("rclone.exe", "-")


@pytest.mark.parametrize(
    ("host", "extra", "level", "user"),
    [
        ("DC-01", {}, "High", "EXAMPLECORP\\it.admin"),
        ("FS-01", {}, "Medium", "EXAMPLECORP\\finance.user01"),
        ("FS-01", {"user": "SYSTEM"}, "System", "NT AUTHORITY\\SYSTEM"),
        ("KIOSK", {}, "System", "NT AUTHORITY\\SYSTEM"),
        ("FS-01", {"integrity": "High"}, "High", "EXAMPLECORP\\finance.user01"),
    ],
)
def test_integrity_level_follows_the_user(host, extra, level, user):
    [event] = _events(
        SYSMON, type="host.process", host=host, image="C:\\Temp\\a.exe", command_line="a", **extra
    )
    assert (event["IntegrityLevel"], event["User"]) == (level, user)


def test_the_list_of_windows_programs_is_well_formed():
    files = json.loads(FILES.read_text(encoding="utf-8"))["files"]
    assert len(files) > 80
    for path, entry in files.items():
        assert path == path.lower() and path.startswith("c:\\windows\\")
        assert all(entry[k] for k in ("original_file_name", "description", "file_version"))


# --- bytes of a connection -----------------------------------------------------------------------

UPLOAD = {"src": "FS-01", "dst": "203.0.113.9", "port": 22, "bytes_sent": 80_000_000_000}


def test_fortigate_shows_the_volume_of_an_upload():
    line = _traffic(FORTIGATE, "fortinet.fortigate", **UPLOAD)
    values = dict(re.findall(r"(\w+)=(\d+)\b", line))
    assert values["sentbyte"] == "80000000000"
    assert int(values["rcvdbyte"]) < int(values["sentbyte"]) // 10
    assert int(values["sentpkt"]) > 50_000_000 and int(values["duration"]) > 3600


def test_panos_shows_the_volume_of_an_upload():
    columns = _traffic(PANOS, "panw.panos", **UPLOAD).split(",")
    total, sent, received = 81_600_000_000, 80_000_000_000, 1_600_000_000
    at = columns.index(str(total))
    assert columns[at : at + 3] == [str(total), str(sent), str(received)]


def test_bytes_alone_is_a_download_and_the_sides_add_up():
    conn = connection({"bytes": 1000}, 12345, inbound=True, timed=False)
    assert (conn["conn.sent"], conn["conn.received"], conn["conn.bytes"]) == (100, 900, 1000)
    for number in range(0, 10**7, 99_991):
        conn = connection({}, number, inbound=True, timed=False)
        assert conn["conn.sent"] + conn["conn.received"] == conn["conn.bytes"] >= 300
        assert conn["conn.packets"] == conn["conn.sent_packets"] + conn["conn.received_packets"]


def test_bytes_and_bytes_sent_exclude_each_other():
    with pytest.raises(ValidationError, match="use either 'bytes' or"):
        NetConnection.model_validate({"type": "net.connection", "bytes": 1, **UPLOAD})


def test_unknown_file_info_is_rejected():
    with pytest.raises(ValidationError):
        HostProcess.model_validate(
            {"type": "host.process", "host": "a", "image": "b", "file_info": {"signed": True}}
        )
