"""`profile approve`: interactive only, validated profiles only, textual rewrite."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
from typer.testing import CliRunner

from synthlog.cli.main import app
from synthlog.errors import InputError
from synthlog.profiles import loader
from synthlog.profiles.approve import approve_text, content_digest
from synthlog.services import profiles as service

ROOT = Path(__file__).parents[2]
FIXTURE = ROOT / "tests" / "fixtures" / "profiles" / "fortinet" / "fortigate" / "utm_ips.yaml"
PID = "fortinet.fortigate.utm_ips"
BUNDLED_REF = "synthlog:samples/fortinet_fortigate/log/utm-ips-log4shell.log"
ELASTIC_PATH = "packages/fortinet_fortigate/data_stream/log/_dev/test/pipeline/elastic-like.log"
ELASTIC_REF = f"elastic-integrations@7500e656:{ELASTIC_PATH}"
IPS_LINE = (
    'date=2026-03-01 time=10:00:00 devname="FGT-A" devid="FG100FTK23000009" '
    'eventtime=1772359200000000000 tz="+0100" logid="0419016384" type="utm" subtype="ips" '
    'level="alert" srcip=203.0.113.9 dstip=10.0.0.5 action="dropped" '
    'attack="Some.Attack" attackid=12345 url="/x"'
)
REVIEWER_LINE = '  reviewed_by: {name: "<reviewer>", date: 2026-11-30}\n'
runner = CliRunner()


def _text(status: str = "validated", *, reviewed: bool = False, extra_field: bool = False) -> str:
    text = FIXTURE.read_text(encoding="utf-8").replace("\r\n", "\n")
    text = text.replace("status: approved", f"status: {status}")
    start = text.index("  samples:")
    end = text.index("  select:")
    refs = f"  samples:\n    - {ELASTIC_REF}\n    - {BUNDLED_REF}\n"
    text = text[:start] + refs + text[end:]
    if not reviewed:
        text = text.replace(REVIEWER_LINE, "")
    if extra_field:  # a field the samples never have: the shape check must fail
        text = text.replace(
            "  - {name: srcip,", "  - {name: invented, const: x}\n  - {name: srcip,", 1
        )
    return text


@pytest.fixture
def lib(tmp_path, synthlog_home) -> Path:
    path = tmp_path / "lib"
    sample = tmp_path / "samples" / "elastic-integrations" / "7500e656aaaaaaaa" / ELASTIC_PATH
    sample.parent.mkdir(parents=True)
    sample.write_text(IPS_LINE + "\n", encoding="utf-8")
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(
        f"library: {path.as_posix()}\nsamples: {(tmp_path / 'samples').as_posix()}\n",
        encoding="utf-8",
    )
    return path


@pytest.fixture
def tty(monkeypatch):
    monkeypatch.setattr("synthlog.cli.profile._interactive", lambda: True)


def _put(lib: Path, text: str, *, draft: bool = False) -> Path:
    path = (
        lib
        / ("_drafts" if draft else "fortinet/fortigate")
        / (f"{PID}.yaml" if draft else "utm_ips.yaml")
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


def approve(*, answers: str = "Dr Reviewer\ny\n"):
    return runner.invoke(app, ["profile", "approve", PID], input=answers)


# --- refusals ------------------------------------------------------------------------------


def test_refused_without_a_terminal(lib):
    path = _put(lib, _text())
    before = path.read_bytes()
    result = approve()  # CliRunner stdin and stdout are not TTYs
    assert result.exit_code == 2
    assert "interactive terminal" in result.stderr
    assert path.read_bytes() == before


def test_refused_before_prompting_even_with_input(lib):
    path = _put(lib, _text())
    before = path.read_bytes()
    assert approve(answers="someone\ny\n").exit_code == 2
    assert path.read_bytes() == before


def test_draft_is_refused(lib, tty):
    path = _put(lib, _text("draft"))
    before = path.read_bytes()
    result = approve()
    assert result.exit_code == 2
    assert "'draft'" in result.stderr and "validate" in result.stderr
    assert path.read_bytes() == before


def test_already_approved_is_refused(lib, tty):
    _put(lib, _text("approved", reviewed=True))
    result = approve()
    assert result.exit_code == 2 and "already approved" in result.stderr


def test_failing_shape_check_is_refused(lib, tty):
    path = _put(lib, _text(extra_field=True))
    before = path.read_bytes()
    result = approve()
    assert result.exit_code == 1
    assert "invented" in result.stderr
    assert path.read_bytes() == before


def test_unknown_profile_is_input_error(lib, tty):
    result = approve()
    assert result.exit_code == 2 and "unknown profile" in result.stderr


def test_declining_the_confirmation_changes_nothing(lib, tty):
    path = _put(lib, _text())
    before = path.read_bytes()
    result = approve(answers="Dr Reviewer\nn\n")
    assert result.exit_code == 1 and "aborted" in result.stdout
    assert path.read_bytes() == before


# --- success -------------------------------------------------------------------------------


def test_approval_rewrites_only_status_and_reviewer(lib, tty):
    path = _put(lib, _text())
    before = path.read_text(encoding="utf-8")
    result = approve()
    assert result.exit_code == 0, result.stdout + result.stderr
    assert "approved:" in result.stdout and "Dr Reviewer" in result.stdout
    assert "shape check just now: passed" in result.stdout  # the reviewer sees the check
    after = path.read_text(encoding="utf-8")
    today = date.today().isoformat()
    # reviewed_by lands at the end of the provenance block, after authored_by
    lines = before.replace("status: validated", "status: approved").splitlines(keepends=True)
    at = next(i for i, ln in enumerate(lines) if ln.startswith("format:"))
    digest = content_digest("".join(lines))
    entry = f'  reviewed_by: {{name: "Dr Reviewer", date: {today}, sha256: {digest}}}\n'
    lines.insert(at, entry)
    assert after == "".join(lines)
    assert content_digest(after) == digest  # the reviewed_by line is outside the digest
    profile = loader.load_file(path)
    assert profile.status == "approved" and profile.provenance.reviewed_by.name == "Dr Reviewer"


def test_draft_folder_file_moves_into_vendor_tree(lib, tty):
    old = _put(lib, _text(), draft=True)
    result = approve()
    assert result.exit_code == 0, result.stdout + result.stderr
    new = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    assert new.is_file() and not old.exists()
    assert "status: approved" in new.read_text(encoding="utf-8")
    assert f"moved: {old} -> {new}" in result.stdout


def test_move_refuses_to_overwrite_an_existing_target(lib, tty):
    old = _put(lib, _text(), draft=True)
    target = lib / "fortinet" / "fortigate" / "utm_ips.yaml"
    target.parent.mkdir(parents=True)
    target.write_text("# something else\n", encoding="utf-8")
    # two files with the id make the id ambiguous: the loader reports the duplicate first
    result = approve()
    assert result.exit_code != 0
    assert old.is_file() and target.read_text(encoding="utf-8") == "# something else\n"


def test_service_rejects_blank_reviewer(lib):
    _put(lib, _text())
    with pytest.raises(InputError, match="reviewer"):
        service.approve(PID, "   ")
    with pytest.raises(InputError, match="control"):
        service.approve(PID, "a\nb")


def test_service_result_reports_paths(lib):
    old = _put(lib, _text(), draft=True)
    result = service.approve(PID, "R. Viewer")
    assert result.old_path == str(old)
    assert result.new_path == str(lib / "fortinet" / "fortigate" / "utm_ips.yaml")
    assert json.loads(result.model_dump_json())["reviewer"] == "R. Viewer"


# --- approve_text (pure) -------------------------------------------------------------------

TODAY = date(2026, 12, 3)


def test_existing_flow_reviewer_is_replaced():
    text = _text(reviewed=True)
    new = approve_text(text, "New Person", TODAY)
    assert new.count("reviewed_by:") == 1
    assert '  reviewed_by: {name: "New Person", date: 2026-12-03, sha256: ' in new
    assert "<reviewer>" not in new
    assert "status: approved" in new


def test_existing_block_style_reviewer_is_replaced_with_its_children():
    text = _text().replace(
        "  authored_by:",
        "  reviewed_by:\n    name: Old\n    date: 2026-01-01\n  authored_by:",
    )
    new = approve_text(text, "New Person", TODAY)
    assert new.count("reviewed_by:") == 1 and "Old" not in new
    assert "  authored_by:" in new  # the sibling after the removed block survives


def test_name_is_quoted_safely():
    new = approve_text(_text(), 'A "B" \\ C: D', TODAY)
    import yaml

    data = yaml.safe_load(new)
    assert data["provenance"]["reviewed_by"]["name"] == 'A "B" \\ C: D'


def test_crlf_files_keep_crlf():
    text = _text().replace("\n", "\r\n")
    new = approve_text(text, "R", TODAY)
    assert "\r\n" in new
    assert new.replace("\r\n", "").count("\n") == 0  # no bare LF introduced
    digest = content_digest(new)
    assert f'reviewed_by: {{name: "R", date: 2026-12-03, sha256: {digest}}}\r\n' in new


def test_comments_and_trailing_blank_lines_are_kept():
    text = _text().replace("format:\n", "\n# note\nformat:\n", 1)
    new = approve_text(text, "R", TODAY)
    assert "\n# note\nformat:" in new
    block_end = new.index('  reviewed_by: {name: "R"')
    assert new.index("\n\n# note", block_end) > block_end  # blank line stays after the entry


def test_not_validated_text_has_nothing_to_rewrite():
    with pytest.raises(InputError, match="status: validated"):
        approve_text(_text("draft"), "R", TODAY)


def test_flow_style_provenance_cannot_be_rewritten():
    text = "status: validated\nprovenance: {samples: [a]}\nformat: {}\n"
    with pytest.raises(InputError, match="provenance"):
        approve_text(text, "R", TODAY)


# --- approval digest ------------------------------------------------------------------------


def _approved(lib) -> Path:
    path = _put(lib, _text())
    assert approve().exit_code == 0
    return path


def _list_line(pid: str = PID) -> str:
    out = runner.invoke(app, ["profile", "list"]).stdout
    return next(ln for ln in out.splitlines() if ln.startswith(pid))


def test_fresh_approval_is_intact(lib, tty):
    _approved(lib)
    item = loader.get(PID, lib)
    assert item.approval == "intact"
    assert item.profile.provenance.reviewed_by.sha256 == content_digest(
        item.path.read_text(encoding="utf-8")
    )
    assert "CHANGED" not in _list_line()


def test_edit_after_approval_is_flagged_and_blocks_fire(lib, tty):
    path = _approved(lib)
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("revision: 1", "revision: 7", 1), encoding="utf-8")
    assert loader.get(PID, lib).approval == "modified"
    assert "CHANGED SINCE APPROVAL" in _list_line()
    doc = json.loads(runner.invoke(app, ["profile", "list", "--json"]).stdout)
    assert doc["data"]["profiles"][0]["approval"] == "modified"
    fired = runner.invoke(app, ["fire", PID, "-n", "1", "--out", "-"])
    assert fired.exit_code == 2 and "changed after it was approved" in fired.stderr
    forced = runner.invoke(app, ["fire", PID, "-n", "1", "--out", "-", "--allow-draft"])
    assert forced.exit_code == 0


def test_line_endings_alone_do_not_count_as_a_change(lib, tty):
    path = _approved(lib)
    path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert loader.get(PID, lib).approval == "intact"


def test_approval_without_digest_is_reported_as_unhashed(lib):
    _put(lib, _text("approved", reviewed=True))
    assert loader.get(PID, lib).approval == "unhashed"
    assert "without a content hash" in _list_line()
