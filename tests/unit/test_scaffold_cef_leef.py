"""`profile scaffold`: CEF and LEEF samples to a draft profile."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import InputError
from synthlog.profiles.scaffold import SampleText, build_draft
from synthlog.profiles.schema import CefBody, LeefBody, Profile
from synthlog.validate.parsers import envelope
from synthlog.validate.parsers.cef import parse_cef
from synthlog.validate.parsers.leef import parse_leef

ROOT = Path(__file__).parents[2]
GOLDEN = ROOT / "tests" / "golden"
PID = "acme.box.events"
runner = CliRunner()

CEF = [
    r"<134>Nov 30 07:00:00 gw1 CEF:0|Acme|Box|10.10|100|Login ok|3|"
    r"rt=1796022000414 src=198.51.100.10 cs1=a\=b cs1Label=policy suser=bob.example",
    r"<134>Nov 30 07:00:01 gw1 CEF:0|Acme|Box|10.10|100|Login ok|3|"
    r"rt=1796022001414 src=198.51.100.11 cs1=c d cs1Label=policy suser=alice.example",
    r"<132>Nov 30 07:00:02 gw1 CEF:0|Acme|Box|10.10|200|Virus \| found|8|"
    r"rt=1796022002414 src=198.51.100.12 cs1=x cs1Label=virusName fname=C:\\Temp\\a.exe",
]


def _draft(lines: list[str], **kwargs):
    ref = "synthlog:samples/acme/box/test.log"
    return build_draft([SampleText(ref, "\n".join(lines) + "\n")], PID, **kwargs)


def _data(draft) -> dict:
    return yaml.safe_load(draft.text)


def _fields(draft) -> dict[str, dict]:
    return {f["name"]: f for f in _data(draft)["fields"]}


def test_cef_header_pairs_and_envelope():
    draft = _draft(CEF)
    data, fields = _data(draft), _fields(draft)
    assert data["format"] == {
        "envelope": {"type": "rfc3164", "facility": 16, "severity": 6},
        "body": {"type": "cef", "version": 0},
    }
    assert fields["deviceVersion"] == {"name": "deviceVersion", "type": "str", "const": "10.10"}
    assert fields["name"]["enum"] == ["Login ok", "Virus | found"]
    assert fields["severity"]["enum"] == [3, 8]
    assert fields["rt"]["gen"] == "time.epoch_ms"
    assert fields["src"]["type"] == "ip"
    assert fields["cs1"]["enum"] == ["a=b", "c d", "x"]
    assert fields["fname"]["const"] == "C:\\Temp\\a.exe" and fields["fname"]["optional"] is True
    assert not any("quote" in f for f in fields.values())
    assert draft.envelope == "rfc3164" and draft.single_line_fields == ["fname"]


def test_each_event_id_keeps_its_name_severity_labels_and_keys():
    one, two = _data(_draft(CEF))["event_types"]
    assert one == {
        "name": "login_ok",
        "weight": 2,
        "set": {
            "deviceEventClassId": "100",
            "name": "Login ok",
            "severity": 3,
            "cs1Label": "policy",
        },
        "exclude": ["fname"],
    }
    assert two["name"] == "virus_found" and two["exclude"] == ["suser"]
    assert two["set"]["cs1Label"] == "virusName" and two["set"]["severity"] == 8


def test_one_event_id_gives_one_default_event_type():
    assert _data(_draft(CEF, select={"deviceEventClassId": "200"}))["event_types"] == [
        {"name": "default"}
    ]


def test_select_by_header_and_by_key():
    draft = _draft(CEF, select={"deviceEventClassId": "100", "suser": "bob.example"})
    assert [(s.lines, s.selected, s.unparsed) for s in draft.samples] == [(3, 1, 0)]
    with pytest.raises(InputError, match="no sample line matches --select"):
        _draft(CEF, select={"name": "nothing"})


def test_ids_that_share_a_name_get_unique_event_types():
    lines = [f"CEF:0|A|B|1|{i}|Same name|1|k=v" for i in (1, 2)] + ["CEF:0|A|B|1|3|99|1|k=v"]
    names = [e["name"] for e in _data(_draft(lines))["event_types"]]
    assert names == ["same_name", "same_name_2", "event_3"]


def test_many_event_ids_keep_the_most_common_ones():
    lines = [f"CEF:0|A|B|1|{i}|n{i}|1|k=v" for i in range(25)] + ["CEF:0|A|B|1|24|n24|1|k=v"]
    draft = _draft(lines)
    types = _data(draft)["event_types"]
    assert len(types) == 20 and "n24" in [t["name"] for t in types]
    assert any("25 event IDs" in w for w in draft.warnings)


def test_text_times_and_epochs_become_generators():
    fields = _fields(
        _draft(
            [
                "CEF:0|A|B|1|1|n|1|start=Nov 30 2026 07:00:00 end=Nov 30 2026 07:00:00.123 "
                "rt=1796022000 cn1=1796022000"
            ]
        )
    )
    assert fields["start"]["fmt"] == "%b %d %Y %H:%M:%S"
    assert fields["end"]["fmt"] == "%b %d %Y %H:%M:%S.%L"
    assert fields["rt"]["gen"] == "time.epoch_s"
    assert fields["cn1"]["const"] == 1796022000  # not a time key


def test_numbers_that_would_change_stay_text():
    lines = [f"CEF:0|A|B|1|1|n|1|ver={v} pct={p}" for v, p in (("10.10", "5"), ("7.1", "1.5"))]
    fields = _fields(_draft(lines))
    assert fields["ver"]["enum"] == ["10.10", "7.1"]
    assert fields["pct"]["enum"] == ["5", "1.5"]


def test_severity_the_standard_does_not_allow_is_replaced_with_a_warning():
    draft = _draft([f"CEF:0|A|B|1|1|n|{s}|k=v" for s in ("high", "", "Low", "42")])
    assert _fields(draft)["severity"]["enum"] == ["High", "Unknown", "Low"]
    assert any("severity" in w and "'42'" in w for w in draft.warnings)


def test_a_key_named_like_a_header_field_renames_the_header_field():
    draft = _draft(["CEF:0|A|B|1|1|n|7|name=bob severity=low headerName=x"])
    data, fields = _data(draft), _fields(draft)
    assert data["format"]["body"]["header"] == {
        "name": "headerHeaderName",
        "severity": "headerSeverity",
    }
    assert fields["headerSeverity"]["const"] == 7 and fields["severity"]["const"] == "low"
    assert fields["headerHeaderName"]["const"] == "n" and fields["name"]["const"] == "bob"
    assert any("renamed" in w for w in draft.warnings)


def test_leef_versions_and_delimiters():
    old = _data(_draft(["LEEF:1.0|A|B|1|login|src=192.0.2.1\tusrName=bob"]))
    assert old["format"]["body"] == {"type": "leef", "version": "1.0"}
    for code in ("^", "x7C", "0x5E"):
        char = {"^": "^", "x7C": "|", "0x5E": "^"}[code]
        line = f"LEEF:2.0|A|B|1|login|{code}|src=192.0.2.1{char}usrName=bob smith"
        draft = _draft([line])
        assert _data(draft)["format"]["body"]["delimiter"] == code
        assert _fields(draft)["usrName"]["const"] == "bob smith"
    empty = _data(_draft(["LEEF:2.0|A|B|1|login||src=192.0.2.1\tusrName=bob"]))
    assert empty["format"]["body"] == {"type": "leef", "version": "2.0"}


def test_leef_event_ids_become_event_types():
    draft = _draft(["LEEF:1.0|A|B|1|Login OK|a=1\tb=2", "LEEF:1.0|A|B|1|4625|a=1"])
    assert _data(draft)["event_types"] == [
        {"name": "login_ok", "weight": 1, "set": {"eventId": "Login OK"}},
        {"name": "event_4625", "weight": 1, "set": {"eventId": "4625"}, "exclude": ["b"]},
    ]


def test_mixed_input_is_reported():
    draft = _draft([*CEF, "CEF:0|broken", "plain text", "<134>CEF:0|Acme|Box|10.10|100|n|3|a=b"])
    assert [(s.lines, s.selected, s.unparsed) for s in draft.samples] == [(6, 4, 2)]
    assert any("syslog headers" in w for w in draft.warnings)
    with pytest.raises(InputError, match="mix CEF and LEEF"):
        _draft([CEF[0], "LEEF:1.0|a|b|c|d|k=v"])
    with pytest.raises(InputError, match="no parsable lines"):
        _draft(["CEF:0|broken"])


def test_rfc5424_header():
    draft = _draft(["<134>1 2026-11-30T07:00:00Z gw1 box 77 - CEF:0|A|B|1|1|n|1|k=v"])
    assert _data(draft)["format"]["envelope"] == {
        "type": "rfc5424",
        "facility": 16,
        "severity": 6,
        "timezone": "utc",
        "app_name": {"const": "box"},
        "procid": {"gen": "int", "args": {"min": 77, "max": 77}},
    }
    with pytest.raises(InputError, match="structured data"):
        _draft(["<134>1 2026-11-30T07:00:00Z gw1 box 77 - - CEF:0|A|B|1|1|n|1|k=v"])


# --- scaffold, validate, fire ---------------------------------------------------------------

ELASTIC_PATH = "packages/x/data_stream/log/_dev/test/pipeline/test.log"


@pytest.mark.parametrize("kind", ["cef", "leef", "cef_by_id"])
def test_a_draft_passes_the_shape_check_and_can_be_fired(kind, tmp_path, synthlog_home):
    if kind == "cef_by_id":
        text = "\n".join(CEF) + "\n"
    else:
        text = (GOLDEN / f"examplecorp.gateway.{kind}.seed7.log").read_bytes().decode("utf-8")
    samples = tmp_path / "samples"
    sample = samples / "elastic-integrations" / "7500e656aaaaaaaa" / ELASTIC_PATH
    sample.parent.mkdir(parents=True)
    sample.write_bytes(text.encode("utf-8"))
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(
        f"library: {(tmp_path / 'lib').as_posix()}\nsamples: {samples.as_posix()}\n",
        encoding="utf-8",
    )

    def run(*args: str):
        result = runner.invoke(app, list(args))
        assert result.exit_code == 0, result.stdout + result.stderr
        return result

    ref = f"elastic-integrations@7500e656:{ELASTIC_PATH}"
    made = json.loads(run("profile", "scaffold", ref, "--id", PID, "--json").stdout)["data"]
    profile = Profile.model_validate(yaml.safe_load(Path(made["path"]).read_text("utf-8")))
    run("profile", "validate", PID)
    lines = run("fire", PID, "-n", "60", "--allow-draft").stdout.splitlines()
    assert len(lines) == 60
    body = profile.format.body
    assert isinstance(body, CefBody | LeefBody)
    parse = parse_cef if isinstance(body, CefBody) else parse_leef
    id_key = body.header_fields[3]
    events = [{p.key: p.value for p in parse(envelope.split(x).body, body)} for x in lines]
    if kind == "cef_by_id":
        seen = {(e[id_key], e["name"], e["severity"], "fname" in e) for e in events}
        assert seen == {("100", "Login ok", "3", False), ("200", "Virus | found", "8", True)}
