"""The free-text body: templates, parsing back, profile checks, shape check, retime, scaffold."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.env.lab_default import Device
from synthlog.errors import InputError
from synthlog.pipeline.retime import Retimer
from synthlog.profiles.scaffold import SampleText, build_draft
from synthlog.profiles.schema import Profile, TextBody, check_references, text_parts
from synthlog.profiles.textmine import tokenize
from synthlog.render.engine import Engine
from synthlog.validate.parsers.text import TextParseError, parse_text

WHEN = datetime(2026, 11, 30, 7, 0, 0, tzinfo=UTC)
DEVICE = Device(id="fw-1", hostname="FW-1", serial="S1", source_ip="192.0.2.5")
PID = "acme.box.events"
runner = CliRunner()


def _profile(**changes: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": PID,
        "vendor": "Acme",
        "product": "Box",
        "log_type": "events",
        "provenance": {"samples": ["synthlog:samples/x.log"]},
        "format": {
            "envelope": {"type": "pri", "facility": 20, "severity": {"from": "event.level"}},
            "body": {
                "type": "text",
                "prefix": "{time} {host} : %BOX-{level}-{id}: ",
                "templates": {
                    "deny": 'Deny {proto} src {src}/{sport} by "{acl}"{user}',
                    "login": "Login {{{who}}} from {src} ({src})",
                },
            },
        },
        "fields": [
            {"name": "time", "gen": "time.local", "fmt": "%b %d %Y %H:%M:%S"},
            {"name": "host", "from": "device.hostname"},
            {"name": "level", "type": "int", "const": 6},
            {"name": "id", "const": "0"},
            {"name": "proto", "enum": ["tcp", "udp"]},
            {"name": "src", "type": "ip", "const": "192.0.2.9"},
            {"name": "sport", "type": "int", "const": 1024},
            {"name": "acl", "const": "acl one"},
            {"name": "user", "optional": True, "const": None},
            {"name": "who", "const": "bob\nsmith"},
        ],
        "event_types": [
            {"name": "deny", "set": {"level": 4, "id": "106023"}},
            {"name": "login", "set": {"id": "605005"}},
        ],
    }
    data.update(changes)
    return data


def _engine(data: dict[str, Any], event: str) -> tuple[Profile, str]:
    profile = Profile.model_validate(data)
    assert check_references(profile) == []
    return profile, Engine(profile, random.Random(1), event=event).render(DEVICE, {}, WHEN).line


# --- templates and parsing ------------------------------------------------------------------


def test_text_parts_and_literal_braces():
    assert text_parts("a {b}{{c}} {d.e}") == [
        ("text", "a "),
        ("field", "b"),
        ("text", "{c} "),
        ("field", "d.e"),
    ]
    for bad in ("a {b", "a } b", "{}", "{a b}"):
        with pytest.raises(ValueError, match="unmatched"):
            text_parts(bad)


def test_render_fills_the_template_of_the_event_type():
    _, deny = _engine(_profile(), "deny")
    assert deny in (
        f'<164>Nov 30 2026 07:00:00 FW-1 : %BOX-4-106023: Deny {p} src 192.0.2.9/1024 by "acl one"'
        for p in ("tcp", "udp")
    )
    _, login = _engine(_profile(), "login")
    assert login == (
        "<166>Nov 30 2026 07:00:00 FW-1 : %BOX-6-605005: Login {bob smith} from "
        "192.0.2.9 (192.0.2.9)"
    )


def test_a_line_is_read_back_by_its_own_template():
    profile, line = _engine(_profile(), "login")
    body = profile.format.body
    assert isinstance(body, TextBody)
    spans: list[tuple[int, int]] = []
    text = line[5:]
    name, pairs = parse_text(text, body, spans)
    assert name == "login"
    assert [(p.key, p.value) for p in pairs] == [
        ("time", "Nov 30 2026 07:00:00"),
        ("host", "FW-1"),
        ("level", "6"),
        ("id", "605005"),
        ("who", "bob smith"),
        ("src", "192.0.2.9"),
    ]
    assert [text[a:b] for a, b in spans] == [p.value for p in pairs]
    # a repeated field must repeat its value, an ip field must be one, the ID is fixed
    for wrong in (
        text.replace("(192.0.2.9)", "(192.0.2.8)"),
        text.replace("192.0.2.9", "portal"),
        text.replace("605005", "605006"),
        "something else",
    ):
        with pytest.raises(TextParseError):
            parse_text(wrong, body)


def test_the_template_with_the_most_fixed_text_wins():
    body = TextBody(
        type="text", templates={"short": "Deny {a} by {b}", "long": "Deny {a} type {t} by {b}"}
    )
    assert parse_text("Deny x type 3 by y", body)[0] == "long"
    assert parse_text("Deny x by y", body)[0] == "short"


# --- profile checks -------------------------------------------------------------------------


def test_template_checks():
    data = _profile()
    data["format"]["body"]["templates"] = {"deny": "Deny {nope} {who}", "other": "x"}
    data["event_types"][0]["exclude"] = ["who"]
    messages = [i.message for i in check_references(Profile.model_validate(data))]
    assert "event type 'login' has no template" in messages
    assert "unknown field '{nope}'" in messages
    assert "field 'who' is left out by the event type" in messages
    assert "unknown event type" in messages
    for bad in ({"deny": "a {b"}, {"deny": "a\nb"}, {}):
        with pytest.raises(ValidationError):
            TextBody(type="text", templates=bad)


# --- replay ---------------------------------------------------------------------------------


def test_retime_moves_the_text_time_and_nothing_else():
    profile, line = _engine(_profile(), "deny")
    retimer = Retimer(profile)
    times = retimer.analyze(line)
    assert times is not None
    assert retimer.render(line, times, timedelta(days=2, hours=1)) == line.replace(
        "Nov 30 2026 07:00:00", "Dec 02 2026 08:00:00"
    )
    assert retimer.analyze("<164>not a line of this profile") is None

    padded = line.replace("Nov 30 2026", "Aug  6 2026")
    times = retimer.analyze(padded)
    assert times is not None
    for days, date in ((1, "Aug  7 2026"), (4, "Aug 10 2026")):
        moved = retimer.render(padded, times, timedelta(days=days))
        assert moved == padded.replace("Aug  6 2026", date)


# --- scaffold -------------------------------------------------------------------------------

ASA = [
    "<166>Nov 30 2026 07:00:00 fw1 : %ASA-6-302016: Teardown UDP connection 11 for "
    "outside:198.51.100.7/53 to inside:10.0.0.5/40001 duration 0:00:10 bytes 148",
    "<166>Nov 30 2026 07:00:01 fw1 : %ASA-6-302016: Teardown UDP connection 12 for "
    "outside:198.51.100.8/53 to inside:10.0.0.6/40002 duration 0:01:10 bytes 99",
    "<164>Nov 30 2026 07:00:02 fw1 : %ASA-4-106023: Deny tcp src outside:203.0.113.9/5000 "
    'dst dmz:10.0.1.5/22 by access-group "outside_in" [0x0, 0x0]',
    "<164>Nov 30 2026 07:00:03 fw1 : %ASA-4-106023: Deny udp src outside:203.0.113.9/5001 "
    'dst inside:10.0.0.5/53 by access-group "outside_in" [0x0, 0x0]',
]
SSHD = [
    "<38>Nov 30 07:00:00 web1 sshd[811]: Failed password for root from 203.0.113.9 port 4001 ssh2",
    "<38>Nov 30 07:00:05 web1 sshd[812]: Failed password for bob from 203.0.113.8 port 4002 ssh2",
    "<38>Nov 30 07:00:09 web1 sshd[812]: Connection closed by 203.0.113.8 {preauth}",
]


def _draft(lines: list[str], **kwargs: Any):
    return build_draft(
        [SampleText("synthlog:samples/acme/box/test.log", "\n".join(lines) + "\n")], PID, **kwargs
    )


def _data(draft: Any) -> dict[str, Any]:
    return yaml.safe_load(draft.text)


def test_tokens_join_back_to_the_text():
    text = 'a-b 0:01:10 fe80::1 "x y" [0x1f] 10.0.0.1/53, 00:11:22:33:44:55 ::  Ö1. "open'
    tokens = tokenize(text)
    assert "".join(t.text for t in tokens) == text
    assert [(t.kind, t.text) for t in tokens if t.kind not in ("sep", "word")] == [
        ("duration", "0:01:10"),
        ("ip", "fe80::1"),
        ("str", "x y"),
        ("hex", "0x1f"),
        ("ip", "10.0.0.1"),
        ("int", "53"),
        ("mac", "00:11:22:33:44:55"),
        ("ip", "::"),
    ]


def test_scaffold_tagged_messages():
    draft = _draft(ASA)
    data = _data(draft)
    assert data["format"]["envelope"] == {
        "type": "pri",
        "facility": 20,
        "severity": {"from": "event.level"},
    }
    body = data["format"]["body"]
    assert body["prefix"] == "{time} {hostname} : %ASA-{level}-{message_id}: "
    assert body["templates"] == {
        "m302016": "Teardown UDP connection {m302016.connection} for outside:{m302016.outside}/"
        "{m302016.outside_port} to inside:{m302016.inside}/{m302016.inside_port} "
        "duration {m302016.duration} bytes {m302016.bytes}",
        "m106023": "Deny {m106023.deny} src outside:{m106023.outside}/{m106023.outside_port} "
        "dst {m106023.dst}:{m106023.dst_ip}/{m106023.dst_port} by access-group "
        '"{m106023.access_group}" [{m106023.access_group_hex}, {m106023.access_group_hex2}]',
    }
    fields = {f["name"]: f for f in data["fields"]}
    assert fields["time"]["fmt"] == "%b %d %Y %H:%M:%S"
    assert fields["hostname"]["from"] == "device.hostname"
    assert fields["m302016.bytes"]["args"] == {"min": 99, "max": 148}
    assert fields["m106023.deny"]["enum"] == ["tcp", "udp"]
    assert data["event_types"][1] == {
        "name": "m106023",
        "weight": 2,
        "set": {"level": 4, "message_id": "106023"},
        "include": ["time", "hostname", "level", "message_id", "m106023.*"],
    }


def test_scaffold_select_and_lines_that_do_not_fit():
    draft = _draft([*ASA, "no tag here", "%ASA-6-1: other start"], select={"message_id": "106023"})
    assert [(s.lines, s.selected, s.unparsed) for s in draft.samples] == [(6, 2, 2)]
    assert [e["name"] for e in _data(draft)["event_types"]] == ["m106023"]
    assert any("2 line(s) start differently" in w for w in draft.warnings)
    with pytest.raises(InputError, match="no sample line matches --select"):
        _draft(ASA, select={"message_id": "1"})
    with pytest.raises(InputError, match="cannot select free-text lines by 'bytes'"):
        _draft(ASA, select={"bytes": "1"})


def test_scaffold_untagged_messages():
    data = _data(_draft(SSHD))
    assert data["format"]["envelope"] == {"type": "rfc3164", "facility": 4, "severity": 6}
    assert data["format"]["body"]["templates"] == {
        "sshd_failed_password_for": "sshd[{sshd_failed_password_for.sshd}]: Failed password for "
        "{sshd_failed_password_for.for_word} from {sshd_failed_password_for.from_ip} port "
        "{sshd_failed_password_for.port} ssh2",
        "sshd_connection_closed_by": "sshd[{sshd_connection_closed_by.sshd}]: Connection closed "
        "by {sshd_connection_closed_by.by_ip} {{preauth}}",
    }


def test_scaffold_keeps_a_colon_after_the_header_host():
    lines = [x.replace("<166>Nov 30 2026", "Nov 30").replace("fw1 :", "fw1:") for x in ASA[:2]]
    envelope = _data(_draft(lines))["format"]["envelope"]
    assert envelope["type"] == "rfc3164" and envelope["hostname"] == {"const": "fw1:"}


def test_scaffold_caps_the_messages():
    lines = [f"<166>Nov 30 2026 07:00:00 fw1 : %ASA-6-{i}: message {i}" for i in range(100, 125)]
    draft = _draft([*lines, lines[-1]])
    names = [e["name"] for e in _data(draft)["event_types"]]
    assert len(names) == 20 and "m124" in names
    assert any("25 different messages" in w for w in draft.warnings)


ELASTIC_PATH = "packages/x/data_stream/log/_dev/test/pipeline/test.log"


@pytest.mark.parametrize("lines", [ASA, SSHD], ids=["tagged", "untagged"])
def test_scaffold_validate_fire_and_replay(lines, tmp_path, synthlog_home):
    samples = tmp_path / "samples"
    sample = samples / "elastic-integrations" / "7500e656aaaaaaaa" / ELASTIC_PATH
    sample.parent.mkdir(parents=True)
    sample.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    synthlog_home.mkdir(parents=True, exist_ok=True)
    library = tmp_path / "lib"
    (synthlog_home / "config.yaml").write_text(
        f"library: {library.as_posix()}\nsamples: {samples.as_posix()}\n", encoding="utf-8"
    )

    def run(*args: str, code: int = 0):
        result = runner.invoke(app, list(args))
        assert result.exit_code == code, result.stdout + result.stderr
        return result

    ref = f"elastic-integrations@7500e656:{ELASTIC_PATH}"
    made = json.loads(run("profile", "scaffold", ref, "--id", PID, "--json").stdout)["data"]
    run("profile", "validate", PID)
    out = run("fire", PID, "-n", "50", "--allow-draft").stdout.splitlines()
    assert len(out) == 50 and out != lines

    # a message no sample has is reported, as an event ID without a sample is for Windows
    path = Path(made["path"])
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("connection", "session").replace("password", "key"), "utf-8")
    failed = json.loads(run("profile", "validate", PID, "--json", code=1).stdout)
    assert "event_type" in json.dumps(failed)
