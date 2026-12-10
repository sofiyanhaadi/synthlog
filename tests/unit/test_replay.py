"""`synthlog replay`: reading time fields, shifting them by one delta, loops, pacing, run record.

Fixtures are rendered by synthlog itself from the profiles in the repo library; nothing here
depends on third-party sample files (one optional test uses the Elastic PAN-OS sample if it
is present next to the repo).
"""

from __future__ import annotations

import json
import re
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import RunInterrupted
from synthlog.pipeline.fire import render_lines
from synthlog.pipeline.retime import Retimer
from synthlog.pipeline.timefmt import TimeFmt, UnsupportedFormat, parse_iso
from synthlog.profiles import loader
from synthlog.profiles.schema import CsvBody, KvBody
from synthlog.services import replay as service
from synthlog.validate.parsers.csv import parse_csv
from synthlog.validate.parsers.json import scan_json
from synthlog.validate.parsers.kv import parse_kv

ROOT = Path(__file__).parents[2]
LIBRARY = ROOT / "profiles"
FIXTURE = ROOT / "tests" / "fixtures" / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
ELASTIC = (
    ROOT.parent
    / "LogSample"
    / "elastic-integrations"
    / "core"
    / "01_Firewall_NGFW"
    / "panw"
    / "panos"
    / "test-panw-panos-traffic-sample.log"
)
START = datetime(2026, 11, 30, 7, 0, 0, tzinfo=UTC)
TARGET = "2026-12-09T10:00:00+07:00"  # 03:00:00 UTC
runner = CliRunner()

_FORTI = re.compile(r"date=(\d{4})-(\d{2})-(\d{2}) time=(\d{2}):(\d{2}):(\d{2})")
_STAMP = re.compile(r"(\d{4})[-/](\d{2})[-/](\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?")


def profile_of(profile_id: str):
    vendor, product, name = profile_id.split(".")
    return loader.load_file(LIBRARY / vendor / product / f"{name}.yaml")


def render(profile_id: str, count: int, *, interval: float = 1.0, start=START, rep=None):
    return render_lines(
        profile_of(profile_id),
        seed=1,
        start=start,
        interval=interval,
        count=count,
        representation=rep,
    )


def write(tmp_path: Path, lines: list[str], name: str = "in.log") -> Path:
    path = tmp_path / name
    path.write_bytes("".join(f"{line}\n" for line in lines).encode("utf-8"))
    return path


def replay(path: Path, *args: str):
    return runner.invoke(app, ["replay", str(path), *args])


def out_lines(result) -> list[str]:
    assert result.exit_code == 0, result.stderr
    return result.stdout_bytes.decode("utf-8").split("\n")[:-1]


def stamps(line: str) -> list[datetime]:
    """Every `YYYY-MM-DD[T ]HH:MM:SS[.fff]` or `YYYY/MM/DD HH:MM:SS` in the line."""
    found = []
    for m in _STAMP.finditer(line):
        micro = int((m[7] or "0")[:6].ljust(6, "0"))
        found.append(datetime(*(int(m[i]) for i in range(1, 7)), micro))
    if m := _FORTI.search(line):  # FortiGate: the date and the time are separate fields
        found.append(datetime(*(int(m[i]) for i in range(1, 7))))
    return found


def assert_one_delta(old: list[str], new: list[str]) -> timedelta:
    """Same number of stamps per line, and every one of them moved by the same amount."""
    assert len(old) == len(new)
    deltas = set()
    for a, b in zip(old, new, strict=True):
        before, after = stamps(a), stamps(b)
        assert before and len(before) == len(after)
        deltas.update(y - x for x, y in zip(before, after, strict=True))
    assert len(deltas) == 1, deltas
    (delta,) = deltas
    assert delta == timedelta(seconds=round(delta.total_seconds()))
    return delta


def spacing(lines: list[str]) -> list[timedelta]:
    firsts = [stamps(line)[0] for line in lines]
    return [b - a for a, b in zip(firsts, firsts[1:], strict=False)]


def mask(retimer: Retimer, line: str) -> str:
    """The line with every time value cut out: what must stay as it was."""
    times = retimer.analyze(line)
    assert times is not None
    spans = [(p.start, p.end) for u in times.units for p in u.pieces]
    if times.header:
        spans.append((times.header.start, times.header.end))
    if times.message:  # Wazuh EventChannel: the message repeats event data (checked on its own)
        spans.append(times.message)
    for start, end in sorted(spans, reverse=True):
        line = line[:start] + "#" + line[end:]
    return line


# --- the pieces: pattern reader, parser spans ---------------------------------------------


@pytest.mark.parametrize(
    ("fmt", "text", "seconds", "expected"),
    [
        ("%Y/%m/%d %H:%M:%S", "2018/11/30 23:59:58", 5, "2018/12/01 00:00:03"),
        (
            "%Y-%m-%dT%H:%M:%S.%f0Z",
            "2026-12-09T23:59:58.8412357Z",
            2,
            "2026-12-10T00:00:00.8412357Z",
        ),
        ("%Y-%m-%d %H:%M:%S.%f", "2026-12-09 23:59:58.841", 1, "2026-12-09 23:59:59.841"),
        (
            "%Y-%m-%dT%H:%M:%S.%L%z",
            "2026-12-09T23:59:58.888+07:00",
            2,
            "2026-12-10T00:00:00.888+07:00",
        ),
        ("%Y-%m-%dT%H:%M:%SZ", "2026-12-31T23:59:59Z", 1, "2027-01-01T00:00:00Z"),
        ("%Y%m%d", "20261231", 86400, "20270101"),
        ("%H:%M:%S", "23:59:59", 2, "00:00:01"),
    ],
)
def test_timefmt_writes_the_same_shape(fmt, text, seconds, expected):
    reader = TimeFmt(fmt)
    parsed = reader.parse(text)
    assert parsed is not None
    assert reader.render(parsed, parsed.wall + timedelta(seconds=seconds)) == expected


@pytest.mark.parametrize("text", ["", "garbage", "2026/13/45 25:61:61", "2026-12-09 23:59:58"])
def test_timefmt_rejects_other_text(text):
    assert TimeFmt("%Y/%m/%d %H:%M:%S").parse(text) is None


def test_timefmt_unsupported_directive():
    with pytest.raises(UnsupportedFormat):
        TimeFmt("%b %d %H:%M:%S")


def test_parse_iso_keeps_fraction_and_zone():
    reader, parsed = parse_iso("2026-12-09T23:59:58.123456+07:00")  # type: ignore[misc]
    assert reader.render(parsed, parsed.wall + timedelta(seconds=2)).endswith("00.123456+07:00")
    assert parse_iso("-") is None


def test_value_spans_of_kv_csv_and_json():
    kv = KvBody(type="kv", prefix="[", suffix="]", pair_sep="; ", assign=":")
    text = '[a:"x y"; b:12; c:"2026"]'
    spans: list[tuple[int, int]] = []
    parse_kv(text, kv, spans)
    assert [text[s:e] for s, e in spans] == ["x y", "12", "2026"]
    cells = '1,"a,b",,x'
    spans = []
    parse_csv(cells, CsvBody(type="csv"), spans)
    assert [cells[s:e] for s, e in spans] == ["1", "a,b", "", "x"]
    doc = '{"a": {"b": "t\\"q", "n": [1, 2.5]}, "c": null, "d": []}'
    found = scan_json(doc)
    assert doc[slice(*found["a.b"][0])] == 't\\"q'
    assert [doc[s:e] for s, e in found["a.n[]"]] == ["1", "2.5"]
    assert doc[slice(*found["c"][0])] == "null"


# --- retime: every field moves by the same delta --------------------------------------------


def _panos_case(tmp_path: Path, retime: str):
    lines = render("panw.panos.traffic", 12, interval=7)
    result = replay(write(tmp_path, lines), "--profile", "panw.panos.traffic", "--retime", retime)
    return lines, out_lines(result)


def test_panos_retime_to_a_time(tmp_path):
    lines, new = _panos_case(tmp_path, TARGET)
    delta = assert_one_delta(lines, new)
    assert delta == datetime(2026, 12, 9, 3, 0) - stamps(lines[0])[0]
    assert new[0].startswith("<14>Dec  9 03:00:0") and ",2026/12/09 03:00:00," in new[0]
    # the spacing between lines is the file's, in the same order
    assert spacing(new) == spacing(lines)
    assert len(set(spacing(new))) > 1  # not evenly spaced to begin with: jitter
    retimer = Retimer(profile_of("panw.panos.traffic"))
    assert [mask(retimer, a) for a in lines] == [mask(retimer, b) for b in new]


def test_panos_retime_now_lands_on_now(tmp_path):
    lines, new = _panos_case(tmp_path, "now")
    assert_one_delta(lines, new)
    first = stamps(new[0])[0]
    assert abs(first - datetime.now(UTC).replace(tzinfo=None)) < timedelta(seconds=30)


def test_default_retime_with_a_profile_is_now(tmp_path):
    lines = render("panw.panos.traffic", 3)
    new = out_lines(replay(write(tmp_path, lines), "--profile", "panw.panos.traffic"))
    assert new != lines
    assert_one_delta(lines, new)


def test_fortigate_date_and_time_cross_midnight_together(tmp_path):
    first = START.replace(hour=23, minute=59, second=50)
    shift = int((datetime(2026, 12, 31, 23, 59, 55, tzinfo=UTC) - first).total_seconds())
    lines = render("fortinet.fortigate.traffic", 8, interval=3, start=first)
    result = replay(
        write(tmp_path, lines),
        "--profile",
        "fortinet.fortigate.traffic",
        "--retime",
        "2026-12-31T23:59:55Z",
    )
    new = out_lines(result)
    seen = set()
    for old, line in zip(lines, new, strict=True):
        date, clock = re.search(r"date=(\S+) time=(\S+)", line).groups()  # type: ignore[union-attr]
        seen.add(date)
        epoch_ns = int(re.search(r"eventtime=(\d+)", line)[1])  # type: ignore[index]
        moment = datetime.fromtimestamp(epoch_ns // 1_000_000_000, UTC)
        assert f"{date} {clock}" == moment.strftime("%Y-%m-%d %H:%M:%S")  # tz is +0000
        before = int(re.search(r"eventtime=(\d+)", old)[1])  # type: ignore[index]
        assert epoch_ns - before == shift * 10**9  # exact, down to the nanosecond
        assert 'tz="+0000"' in line
    assert seen == {"2026-12-31", "2027-01-01"}
    retimer = Retimer(profile_of("fortinet.fortigate.traffic"))
    assert [mask(retimer, a) for a in lines] == [mask(retimer, b) for b in new]


def test_epoch_ns_delta_is_exact():
    profile = profile_of("fortinet.fortigate.traffic")
    line = render("fortinet.fortigate.traffic", 1)[0]
    retimer = Retimer(profile)
    times = retimer.analyze(line)
    assert times is not None
    new = retimer.render(line, times, timedelta(seconds=3600))
    old_ns, new_ns = (int(re.search(r"eventtime=(\d+)", x)[1]) for x in (line, new))  # type: ignore[index]
    assert new_ns - old_ns == 3600 * 10**9


def test_rfc3164_header_year_comes_from_the_body(tmp_path):
    # Dec 31 -> Jan 1 inside the file: the header has no year, the body does
    lines = render(
        "panw.panos.traffic",
        4,
        start=START.replace(month=12, day=31, hour=23, minute=59, second=58),
    )
    retimer = Retimer(profile_of("panw.panos.traffic"))
    assert [retimer.analyze(x).header.wall.year for x in lines] == [2026, 2026, 2027, 2027]  # type: ignore[union-attr]
    result = replay(
        write(tmp_path, lines),
        "--profile",
        "panw.panos.traffic",
        "--retime",
        "2028-02-29T12:00:00Z",
    )
    new = out_lines(result)
    assert new[0].startswith("<14>Feb 29 12:00:0")
    assert_one_delta(lines, new)
    for line in new:  # the header and the body say the same time
        header = re.match(r"<\d+>(\w{3}) +(\d+) (\d\d:\d\d:\d\d) ", line)
        assert header and header[3] in line.split(",")[1]


def test_rfc5424_header_and_epoch_field_move_together(tmp_path):
    lines = render("checkpoint.firewall.firewall", 5, interval=2)
    result = replay(
        write(tmp_path, lines),
        "--profile",
        "checkpoint.firewall.firewall",
        "--retime",
        TARGET,
    )
    new = out_lines(result)
    base = int(datetime(2026, 12, 9, 3, 0, 0, tzinfo=UTC).timestamp())
    assert f'time:"{base}"' in new[0]
    for line in new:  # the header and the epoch field say the same second
        epoch = int(re.search(r'time:"(\d+)"', line)[1])  # type: ignore[index]
        assert line.startswith(f"<134>1 {datetime.fromtimestamp(epoch, UTC):%Y-%m-%dT%H:%M:%S}Z ")
    retimer = Retimer(profile_of("checkpoint.firewall.firewall"))
    assert [mask(retimer, a) for a in lines] == [mask(retimer, b) for b in new]


def test_json_profile_vision_one_including_nested_times(tmp_path):
    lines = render("trendmicro.vision_one.alert", 4, interval=5)
    new = out_lines(
        replay(
            write(tmp_path, lines), "--profile", "trendmicro.vision_one.alert", "--retime", TARGET
        )
    )
    delta = assert_one_delta(lines, new)
    assert delta == datetime(2026, 12, 9, 3, 0) - stamps(lines[0])[0]
    doc = json.loads(new[0])
    assert doc["createdDateTime"] == "2026-12-09T03:00:00Z"
    assert len(stamps(new[0])) == 6  # created, updated and four matchedDateTime values
    retimer = Retimer(profile_of("trendmicro.vision_one.alert"))
    assert [mask(retimer, a) for a in lines] == [mask(retimer, b) for b in new]


@pytest.mark.parametrize(
    ("profile_id", "rep"),
    [
        ("microsoft.windows.security", "xml"),
        ("microsoft.windows.security", "wazuh_eventchannel"),
        ("microsoft.windows.sysmon", "xml"),
        ("microsoft.windows.sysmon", "wazuh_eventchannel"),
    ],
)
def test_windows_xml_and_eventchannel(tmp_path, profile_id, rep):
    lines = render(profile_id, 14, interval=2, rep=rep)
    # the representation is found from the lines themselves
    new = out_lines(
        replay(
            write(tmp_path, lines),
            "--profile",
            profile_id,
            "--retime",
            TARGET,
            "--allow-draft",  # the profile may be awaiting (re-)approval
        )
    )
    assert len(new) == len(lines)
    delta = assert_one_delta(lines, new)
    assert delta.total_seconds() == pytest.approx(
        (datetime(2026, 12, 9, 3, 0) - stamps(lines[0])[0]).total_seconds(), abs=1
    )
    retimer = Retimer(profile_of(profile_id), rep)
    assert [mask(retimer, a) for a in lines] == [mask(retimer, b) for b in new]


def test_sysmon_message_repeats_the_event_time(tmp_path):
    lines = render("microsoft.windows.sysmon", 20, rep="wazuh_eventchannel")
    new = out_lines(
        replay(write(tmp_path, lines), "--profile", "microsoft.windows.sysmon", "--retime", TARGET)
    )
    for line in new:
        doc = json.loads(line)
        stamped = {x for x in stamps(doc["win"]["system"]["message"])}
        assert stamped <= set(stamps(line))  # nothing left behind with the old time
        assert all(s.year == 2026 and s.month == 12 and s.day == 9 for s in stamps(line))


# --- retime off, and what needs a profile ---------------------------------------------------


def test_off_is_byte_for_byte_and_needs_no_profile(tmp_path):
    lines = render("panw.panos.traffic", 5) + ["  odd line with trailing spaces  ", "\tüñí"]
    path = tmp_path / "in.log"
    path.write_bytes(("\n".join(lines[:3]) + "\n\n   \n" + "\r\n".join(lines[3:]) + "\n").encode())
    result = replay(path)
    assert result.exit_code == 0, result.stderr
    assert result.stdout_bytes == "".join(f"{line}\n" for line in lines).encode("utf-8")
    off = replay(path, "--profile", "panw.panos.traffic", "--retime", "off")
    assert off.stdout_bytes == result.stdout_bytes


@pytest.mark.parametrize(
    "args",
    [
        ["--retime", "now"],
        ["--retime", TARGET],
        ["--retime", "NOW"],
        ["--representation", "xml"],
        ["--loop"],
        ["--duration", "10s"],
        ["--retime", "tomorrow", "--profile", "panw.panos.traffic"],
        ["--count", "0"],
    ],
)
def test_invalid_combinations_exit_2(tmp_path, args):
    path = write(tmp_path, render("panw.panos.traffic", 2))
    result = replay(path, *args)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "error:" in result.stderr


def test_retime_without_profile_explains_why(tmp_path):
    result = replay(write(tmp_path, ["a"]), "--retime", "now")
    assert "--profile" in result.stderr and "--retime off" in result.stderr


def test_missing_file_and_empty_file_exit_2(tmp_path):
    assert replay(tmp_path / "nope.log").exit_code == 2
    assert replay(write(tmp_path, ["", "  "], "empty.log")).exit_code == 2


def test_unknown_profile_exits_2(tmp_path):
    result = replay(write(tmp_path, ["x"]), "--profile", "no.such.profile")
    assert result.exit_code == 2


# --- loop -----------------------------------------------------------------------------------


def test_loop_timestamps_keep_advancing(tmp_path):
    lines = render("panw.panos.traffic", 5, interval=2)
    out = tmp_path / "o"
    result = replay(
        write(tmp_path, lines),
        "--profile",
        "panw.panos.traffic",
        "--retime",
        "2026-12-09T03:00:00Z",
        "--loop",
        "--count",
        "17",
        "--out",
        f"file:{out}",
        "--json",
    )
    assert result.exit_code == 0, result.stderr
    new = (out / "pa-lab-01.log").read_text(encoding="utf-8").split(chr(10))[:-1]
    assert len(new) == 17
    firsts = [stamps(line)[0] for line in new]
    assert all(
        b > a for a, b in zip(firsts, firsts[1:], strict=False)
    )  # never repeats or goes back
    # one pass spans 8 s and the typical gap is 2 s: the next pass starts 10 s later
    assert firsts[5] - firsts[0] == timedelta(seconds=10)
    assert firsts[10] - firsts[5] == timedelta(seconds=10)
    for k in (1, 2, 3):  # every field of a later pass moved by the same extra amount
        pass_k = new[5 * k : 5 * k + 5]
        moved = {
            b - a
            for x, y in zip(new[:5], pass_k, strict=False)
            for a, b in zip(stamps(x), stamps(y), strict=True)
        }
        assert moved == {timedelta(seconds=10 * k)}
    data = json.loads(result.stdout)["data"]
    record = json.loads((Path(data["run_dir"]) / "run.json").read_text(encoding="utf-8"))
    assert record["loops"] == 4 and record["retime"]["loop_period_seconds"] == 10


def test_loop_without_retime_repeats_the_lines(tmp_path):
    lines = ["a", "b", "c"]
    result = replay(write(tmp_path, lines), "--loop", "--count", "7")
    assert out_lines(result) == ["a", "b", "c", "a", "b", "c", "a"]


def test_count_limits_a_single_pass(tmp_path):
    result = replay(write(tmp_path, ["a", "b", "c"]), "--count", "2")
    assert out_lines(result) == ["a", "b"]
    assert out_lines(replay(write(tmp_path, ["a", "b"]), "--count", "9")) == ["a", "b"]


def test_loop_period_when_all_lines_share_a_time(tmp_path):
    base = render("panw.panos.traffic", 1)[0]
    result = replay(
        write(tmp_path, [base, base]),
        "--profile",
        "panw.panos.traffic",
        "--retime",
        "2026-12-09T03:00:00Z",
        "--loop",
        "--count",
        "6",
    )
    firsts = [stamps(line)[0] for line in out_lines(result)]
    assert firsts[0] == firsts[1] and firsts[2] > firsts[1] and firsts[4] > firsts[3]


# --- lines that cannot be retimed ----------------------------------------------------------


def test_unreadable_lines_pass_through_and_are_counted(tmp_path):
    good = render("panw.panos.traffic", 3, interval=2)
    lines = [
        good[0],
        "this is not a log line",
        good[1],
        "<14>Dec  9 03:00:00 PA-LAB-01 1,not a time",
        good[2],
    ]
    out = tmp_path / "o"
    result = replay(
        write(tmp_path, lines),
        "--profile",
        "panw.panos.traffic",
        "--retime",
        TARGET,
        "--out",
        f"file:{out}",
        "--json",
    )
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)["data"]
    assert data["events"] == 5 and data["not_retimed"] == 2
    assert "2 of 5 line(s)" in result.stderr
    written = (out / "pa-lab-01.log").read_text(encoding="utf-8").split("\n")[:-1]
    assert written[1] == lines[1] and written[3] == lines[3]
    assert written[0] != lines[0] and ",2026/12/09 03:00:00," in written[0]
    record = json.loads((Path(data["run_dir"]) / "run.json").read_text())
    assert record["counts"]["not_retimed"] == 2 and record["counts"]["total"] == 5


def test_first_line_unreadable_anchors_on_the_first_readable_one(tmp_path):
    good = render("panw.panos.traffic", 2, interval=2)
    new = out_lines(
        replay(
            write(tmp_path, ["junk", *good]), "--profile", "panw.panos.traffic", "--retime", TARGET
        )
    )
    assert new[0] == "junk" and ",2026/12/09 03:00:00," in new[1]


def test_all_lines_unreadable_exits_1_and_names_the_profile(tmp_path):
    lines = render("fortinet.fortigate.traffic", 3)
    result = replay(write(tmp_path, lines), "--profile", "panw.panos.traffic", "--retime", "now")
    assert result.exit_code == 1
    assert result.stdout == "" and "--profile" in result.stderr


# --- dry run, gating, sinks -----------------------------------------------------------------


def test_dry_run_shows_retimed_lines_and_writes_nothing(tmp_path, synthlog_home):
    lines = render("panw.panos.traffic", 5, interval=2)
    out = tmp_path / "o"
    result = replay(
        write(tmp_path, lines),
        "--profile",
        "panw.panos.traffic",
        "--retime",
        TARGET,
        "--dry-run",
        "--samples",
        "2",
        "--out",
        f"file:{out}",
    )
    assert result.exit_code == 0, result.stderr
    assert "dry run: nothing was sent or written" in result.stdout
    assert "samples (2):" in result.stdout and ",2026/12/09 03:00:00," in result.stdout
    assert not out.exists()
    assert not list(synthlog_home.rglob("replay-*"))
    assert not list(synthlog_home.rglob("run.json"))


def test_dry_run_to_stdout_sends_no_log_lines(tmp_path):
    result = replay(write(tmp_path, ["a", "b"]), "--dry-run")
    assert result.exit_code == 0
    assert result.stdout.count("\n") < 10 and "samples (2):" in result.stdout


@pytest.fixture
def draft_library(tmp_path, synthlog_home) -> Path:
    lib = tmp_path / "lib"
    target = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    shutil.copy(FIXTURE, target)
    data = yaml.safe_load(target.read_text(encoding="utf-8"))
    data["status"] = "draft"
    target.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


def test_draft_profile_needs_allow_draft(tmp_path, draft_library):
    profile = loader.load_file(draft_library / "fortinet" / "fortigate" / "utm_ips.yaml")
    lines = render_lines(profile, seed=1, start=START, interval=1, count=3)
    path = write(tmp_path, lines)
    result = replay(path, "--profile", "fortinet.fortigate.utm_ips", "--retime", TARGET)
    assert result.exit_code == 2
    assert "draft" in result.stderr and "--allow-draft" in result.stderr
    assert result.stdout == ""
    dry = replay(path, "--profile", "fortinet.fortigate.utm_ips", "--dry-run")
    assert dry.exit_code == 2
    ok = replay(
        path, "--profile", "fortinet.fortigate.utm_ips", "--retime", TARGET, "--allow-draft"
    )
    assert ok.exit_code == 0, ok.stderr
    assert_one_delta(lines, out_lines(ok))


def test_modified_after_approval_is_refused(tmp_path, synthlog_home):
    lib = tmp_path / "lib"
    target = lib / "panw" / "panos" / "traffic.yaml"
    target.parent.mkdir(parents=True)
    shutil.copy(LIBRARY / "panw" / "panos" / "traffic.yaml", target)
    text = target.read_text(encoding="utf-8")
    target.write_text(text + chr(10) + "# edited after approval", encoding="utf-8")
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    lines = render("panw.panos.traffic", 2)
    result = replay(write(tmp_path, lines), "--profile", "panw.panos.traffic")
    assert result.exit_code == 2
    assert "changed after it was approved" in result.stderr


def test_file_sink_and_run_record(tmp_path, synthlog_home):
    lines = render("panw.panos.traffic", 4)
    path = write(tmp_path, lines)
    result = replay(
        path,
        "--profile",
        "panw.panos.traffic",
        "--retime",
        TARGET,
        "--out",
        f"file:{tmp_path / 'o'}",
        "--json",
    )
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)["data"]
    assert data["events"] == 4 and data["loops"] == 1 and data["lines"] == 4
    assert (tmp_path / "o" / "pa-lab-01.log").is_file()
    assert Path(data["run_dir"]).name.startswith("replay-")
    record = json.loads((Path(data["run_dir"]) / "run.json").read_text(encoding="utf-8"))
    assert record["kind"] == "replay"
    assert record["source"]["type"] == "file" and record["source"]["value"] == str(path.resolve())
    assert lines[0] not in json.dumps(record)  # the path is recorded, not the content
    assert record["profile"]["id"] == "panw.panos.traffic" and record["profile"]["revision"] == 2
    assert (
        record["retime"]["mode"] == "time"
        and record["retime"]["delta_seconds"] == 9 * 86400 - 4 * 3600
    )
    assert record["retime"]["target"] == TARGET
    assert record["timing"]["mode"] == "backfill" and record["interrupted"] is False
    assert record["counts"] == {"total": 4, "by_device": {"pa-lab-01": 4}, "not_retimed": 0}


def test_sample_ref_is_resolved(tmp_path):
    ref = "synthlog:samples/panw/panos/threat-vulnerability-log4shell.log"
    result = runner.invoke(
        app,
        [
            "replay",
            ref,
            "--profile",
            "panw.panos.threat",
            "--retime",
            "2026-12-09T03:00:00Z",
            "--json",
            "--out",
            f"file:{tmp_path / 'o'}",
        ],
    )
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)["data"]
    assert data["source"] == ref and data["not_retimed"] == 0
    record = json.loads((Path(data["run_dir"]) / "run.json").read_text(encoding="utf-8"))
    assert record["source"] == {"type": "ref", "value": ref, "lines": data["lines"]}


# --- realtime -------------------------------------------------------------------------------

T0 = datetime(2026, 12, 9, 3, 0, 0, tzinfo=UTC)


class FakeClock:
    """Time that only moves when something sleeps."""

    def __init__(self, interrupt_after: int | None = None) -> None:
        self.t = 1000.0
        self.sleeps = 0
        self.interrupt_after = interrupt_after

    def monotonic(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps += 1
        if self.interrupt_after is not None and self.sleeps > self.interrupt_after:
            raise KeyboardInterrupt
        self.t += seconds

    def now(self) -> datetime:
        return T0 + timedelta(seconds=self.t - 1000.0)


def test_rate_keeps_one_delta_while_sending_faster_than_the_file_was_written(tmp_path):
    lines = render("panw.panos.traffic", 20, interval=30)  # 30 s apart in the file
    out = tmp_path / "o"
    result = service.replay(
        str(write(tmp_path, lines)),
        profile_id="panw.panos.traffic",
        retime="now",
        rate="10/s",
        out=f"file:{out}",
        clock=FakeClock(),
    )
    assert result.events == 20
    new = (out / "pa-lab-01.log").read_text(encoding="utf-8").split("\n")[:-1]
    # the first line gets the send time of the first batch (0.1 s in); the rest keep the spacing
    assert stamps(new[0])[0] == datetime(2026, 12, 9, 3, 0, 0)
    assert spacing(new) == spacing(lines)  # sent 0.1 s apart, still as far apart as in the file
    assert_one_delta(lines, new)
    record = json.loads((Path(result.run_dir) / "run.json").read_text(encoding="utf-8"))
    assert record["timing"]["mode"] == "realtime" and record["timing"]["planned_events"] == 20
    assert result.pacing is not None and record["eps"]["windows"]


def test_rate_with_loop_needs_a_limit(tmp_path):
    path = write(tmp_path, ["a", "b"])
    result = replay(path, "--loop", "--rate", "10/s")
    assert result.exit_code == 2 and "--count or --duration" in result.stderr
    with_duration = service.replay(
        str(path),
        loop=True,
        rate="10/s",
        duration="2s",
        out=f"file:{tmp_path / 'o'}",
        clock=FakeClock(),
    )
    assert with_duration.events == 20 and with_duration.loops == 10


def test_single_pass_with_rate_needs_no_limit(tmp_path):
    result = service.replay(
        str(write(tmp_path, ["a", "b", "c"])),
        rate="100/s",
        out=f"file:{tmp_path / 'o'}",
        clock=FakeClock(),
    )
    assert result.events == 3


def test_ctrl_c_writes_the_run_record_and_exits_130(tmp_path):
    path = write(tmp_path, [str(n) for n in range(8)])
    with pytest.raises(RunInterrupted) as stopped:
        service.replay(
            str(path),
            rate="20/s",
            count=8,
            out=f"file:{tmp_path / 'o'}",
            clock=FakeClock(interrupt_after=2),
        )
    assert stopped.value.exit_code == 130
    data = stopped.value.data
    assert data is not None and data["interrupted"] is True and 0 < data["events"] < 8
    record = json.loads((Path(data["run_dir"]) / "run.json").read_text(encoding="utf-8"))
    assert record["interrupted"] is True


# --- a real sample, when it is around -------------------------------------------------------


@pytest.mark.skipif(not ELASTIC.is_file(), reason="Elastic PAN-OS sample is not next to the repo")
def test_elastic_panos_sample_keeps_one_delta(tmp_path):
    original = [x for x in ELASTIC.read_text(encoding="utf-8").split(chr(10)) if x.strip()]
    new = out_lines(replay(ELASTIC, "--profile", "panw.panos.traffic", "--retime", TARGET))
    assert len(new) == len(original)
    retimer = Retimer(profile_of("panw.panos.traffic"))
    first_old = retimer.analyze(original[0])
    assert first_old is not None
    delta = datetime(2026, 12, 9, 10, 0, 0) - first_old.anchor.wall
    assert new[0].startswith("Dec  9 10:00:01 ") and ",2026/12/09 10:00:00," in new[0]
    for a, b in zip(original, new, strict=True):
        before, after = retimer.analyze(a), retimer.analyze(b)
        assert before is not None and after is not None
        assert [u.wall + delta for u in before.units] == [u.wall for u in after.units]
        assert (before.header is None) == (after.header is None)  # not every line has one
        if before.header and after.header:
            assert before.header.wall + delta == after.header.wall
        assert mask(retimer, a) == mask(retimer, b)
