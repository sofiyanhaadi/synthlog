"""Repo hygiene: attribution wording, personal paths, e-mail addresses, CGNAT addresses, and
the maintainer's private planning documents (kept out of the repo, never referred to).

Scans every file git knows about (tracked, plus new files that are not ignored), skipping
binary files. A failure lists file:line for each hit. The allowlists below hold only generic
system folders and placeholders; if a check finds something real, fix the file instead of
adding the hit to a list.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SELF = "tests/unit/test_repo_hygiene.py"

# Documents that carry the attribution text: "inspired by", never the two words below.
ATTRIBUTION_DOCS = [
    "README.md",
    "THIRD_PARTY.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/compatibility.md",
]
BANNED_WORDS = re.compile(r"\b(based on|official)\b", re.IGNORECASE)

# First folder after a drive letter that is generic (system folders, a work root, temp folders).
DRIVE_FOLDER_ALLOWLIST = (
    "work",
    "windows",
    "program files (x86)",
    "program files",
    "programdata",
    "temp",
    "tmp",
    "dir",  # placeholder folders used by tests
    "tools",
    "users",  # the account folder after it is checked by HOME_PATH
)
DRIVE_PATH = re.compile(r"(?<![A-Za-z0-9_\\])[A-Za-z]:[\\/]+(?=[^\\/\s])")

# Account folders that are placeholders or shared profiles, compared lower case.
HOME_NAME_ALLOWLIST = {
    "public",
    "user",
    "username",
    "name",
    "yourname",
    "you",
    "me",
    "alice",
    "bob",
    "example",
    "runner",
    "runneradmin",
    "default",
    "all users",
    "a&b",  # literal used by an XML-escaping test
}
# Invented accounts of the example organization, such as finance.user01.
SYNTHETIC_ACCOUNT = re.compile(r"[a-z]+\.user\d+", re.IGNORECASE)
HOME_PATH = re.compile(
    r"(?:(?<![A-Za-z0-9_])[A-Za-z]:[\\/]+Users[\\/]+|(?<![\w.-])/Users/|(?<![\w.-])/home/)"
    r"([^\\/\s\"']+)"
)

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
EMAIL_DOMAIN_ALLOWLIST = {
    "example.com",
    "example.org",
    "example.net",
    "anthropic.com",  # only noreply@anthropic.com, checked below
    "users.noreply.github.com",
}

IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d]|\.\d)")
TAILSCALE_V6 = re.compile(r"fd7a:115c:a1e0", re.IGNORECASE)


def _git(*args: str) -> list[str]:
    out = subprocess.run(
        ["git", *args], cwd=ROOT, check=True, capture_output=True, text=True, encoding="utf-8"
    ).stdout
    return [line for line in out.split("\0") if line]


@pytest.fixture(scope="module")
def text_files() -> list[tuple[str, list[str]]]:
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    names = sorted(
        set(_git("ls-files", "-z")) | set(_git("ls-files", "-z", "--others", "--exclude-standard"))
    )
    files: list[tuple[str, list[str]]] = []
    for name in names:
        path = ROOT / name
        if not path.is_file() or name == SELF:
            continue  # removed from the working tree, or this file (it holds the patterns)
        data = path.read_bytes()
        if b"\0" in data[:8192]:
            continue  # binary
        files.append((name, data.decode("utf-8", errors="replace").splitlines()))
    return files


# The maintainer's planning documents stay local (listed in .git/info/exclude, not .gitignore).
PRIVATE_DOCS = re.compile(r"^(SPEC\.md|tasks/|docs/acceptance/)")
PRIVATE_REFERENCE = re.compile(
    r"\bSPEC\b|\bplan Task\b|\bTasks? \d{1,2}\b|\bSC ?#\d+|\bCheckpoint \d\b"
    r"|tasks/(plan|todo)\.md|docs/acceptance"
)


def _report(what: str, hits: list[str]) -> str:
    return f"{what}:\n  " + "\n  ".join(hits)


def test_attribution_docs_avoid_banned_words(text_files):
    hits = []
    for name, lines in text_files:
        if name not in ATTRIBUTION_DOCS:
            continue
        for number, line in enumerate(lines, 1):
            for match in BANNED_WORDS.finditer(line):
                hits.append(f"{name}:{number}: '{match.group(0)}'")
    assert not hits, _report("use 'inspired by'", hits)


def test_no_personal_drive_paths(text_files):
    hits = []
    for name, lines in text_files:
        for number, line in enumerate(lines, 1):
            for match in DRIVE_PATH.finditer(line):
                rest = line[match.end() :].lower()
                if rest[0] in "<{$%":
                    continue  # placeholder such as <name>
                for folder in DRIVE_FOLDER_ALLOWLIST:
                    if rest.startswith(folder) and not rest[len(folder) :][:1].isalnum():
                        break
                else:
                    hits.append(f"{name}:{number}: {line[match.start() : match.end() + 30]!r}")
    assert not hits, _report("drive path outside the generic allowlist", hits)


def test_no_personal_home_folders(text_files):
    hits = []
    for name, lines in text_files:
        for number, line in enumerate(lines, 1):
            for match in HOME_PATH.finditer(line):
                account = match.group(1)
                if account[0] in "<{$%~[" or account.lower() in HOME_NAME_ALLOWLIST:
                    continue
                if SYNTHETIC_ACCOUNT.fullmatch(account):
                    continue
                hits.append(f"{name}:{number}: {match.group(0)!r}")
    assert not hits, _report("home folder of a real-looking account", hits)


def test_no_unexpected_email_addresses(text_files):
    hits = []
    for name, lines in text_files:
        for number, line in enumerate(lines, 1):
            for match in EMAIL.finditer(line):
                if re.search(r"://\S*$", line[: match.start()]):
                    continue  # inside a URL: user@host credentials or a pip VCS ref (repo@tag)
                domain = match.group(1).lower().rstrip(".")
                address = match.group(0).lower()
                if domain == "anthropic.com":
                    ok = address == "noreply@anthropic.com"
                else:
                    ok = domain in EMAIL_DOMAIN_ALLOWLIST or domain.endswith(".example")
                if not ok:
                    hits.append(f"{name}:{number}: {match.group(0)}")
    assert not hits, _report("e-mail address outside the allowlist", hits)


def test_no_cgnat_or_tailscale_addresses(text_files):
    hits = []
    for name, lines in text_files:
        for number, line in enumerate(lines, 1):
            for match in IPV4.finditer(line):
                first, second = int(match.group(1)), int(match.group(2))
                octets = [int(g) for g in match.groups()]
                if max(octets) <= 255 and first == 100 and 64 <= second <= 127:
                    hits.append(f"{name}:{number}: {match.group(0)}")
            if TAILSCALE_V6.search(line):
                hits.append(f"{name}:{number}: Tailscale IPv6 prefix")
    assert not hits, _report("address in 100.64.0.0/10 (CGNAT / Tailscale)", hits)


# --- Third-party content that must not be tracked -------------------------------
#
# Each finder takes the tracked names and a reader (name -> text, "" for binary files), so the
# same code runs on the real tree and on crafted bad trees in the tests below.

ELASTIC_PATH_PARTS = ("_dev/test/pipeline/",)
ELASTIC_EXPECTED_NAME = re.compile(r"-expected\.json$", re.IGNORECASE)
ELASTIC_EXPECTED_HEAD = re.compile(r'\A\s*\{\s*"expected"\s*:\s*\[')

WAZUH_RULESET_TAG = re.compile(r"<(?:decoder|group)\s+name\s*=", re.IGNORECASE)
WAZUH_LOGTEST_LINE = re.compile(r"^\s*log\s+\d+\s+(?:pass|fail)\s*=", re.IGNORECASE | re.MULTILINE)

UWS_MENTION = re.compile(r"ultimate\s*windows\s*security", re.IGNORECASE)
# Documents that say the knowledge base is NOT included; no other file may name the site.
UWS_ALLOWED_DOCS = {"THIRD_PARTY.md", "README.md"}


def find_elastic_files(names: list[str], read) -> list[str]:
    hits = []
    for name in names:
        posix = name.replace("\\", "/")
        if any(part in posix for part in ELASTIC_PATH_PARTS):
            hits.append(f"{name}: path inside an Elastic pipeline test folder")
        elif ELASTIC_EXPECTED_NAME.search(posix):
            hits.append(f"{name}: Elastic '-expected.json' file")
        elif posix.endswith(".json") and ELASTIC_EXPECTED_HEAD.match(read(name)[:200]):
            hits.append(f"{name}: JSON that starts like an Elastic pipeline test result")
    return hits


def find_wazuh_files(names: list[str], read) -> list[str]:
    hits = []
    for name in names:
        posix = name.replace("\\", "/")
        base = posix.rsplit("/", 1)[-1].lower()
        if base == "ossec.conf":
            hits.append(f"{name}: Wazuh ossec.conf")
        elif base.endswith(".xml") and WAZUH_RULESET_TAG.search(read(name)):
            hits.append(f"{name}: Wazuh decoder or rule definitions")
        elif base.endswith(".ini") and WAZUH_LOGTEST_LINE.search(read(name)):
            hits.append(f"{name}: Wazuh logtest .ini file")
    return hits


def find_uws_content(names: list[str], read) -> list[str]:
    hits = []
    for name in names:
        posix = name.replace("\\", "/")
        if posix in UWS_ALLOWED_DOCS:
            continue
        if UWS_MENTION.search(posix) or UWS_MENTION.search(read(name)):
            hits.append(f"{name}: mentions Ultimate Windows Security")
    return hits


def _tree_reader(root: Path):
    def read(name: str) -> str:
        path = root / name
        if not path.is_file():
            return ""
        data = path.read_bytes()
        if b"\0" in data[:8192]:
            return ""
        return data.decode("utf-8", errors="replace")

    return read


@pytest.fixture(scope="module")
def tracked_names() -> list[str]:
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    names = set(_git("ls-files", "-z")) | set(
        _git("ls-files", "-z", "--others", "--exclude-standard")
    )
    return sorted(n for n in names if n != SELF and (ROOT / n).is_file())


def test_no_elastic_samples_tracked(tracked_names):
    hits = find_elastic_files(tracked_names, _tree_reader(ROOT))
    assert not hits, _report("Elastic samples are fetched, never committed", hits)


def test_no_wazuh_files_tracked(tracked_names):
    hits = find_wazuh_files(tracked_names, _tree_reader(ROOT))
    assert not hits, _report("Wazuh ruleset, config and test files stay out of the repo", hits)


def test_no_uws_knowledge_base_tracked(tracked_names):
    hits = find_uws_content(tracked_names, _tree_reader(ROOT))
    assert not hits, _report("Ultimate Windows Security content is not published", hits)


def _write(root: Path, files: dict[str, str]) -> list[str]:
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return sorted(files)


def test_elastic_rule_fires_on_bad_trees(tmp_path):
    names = _write(
        tmp_path,
        {
            "pkg/data_stream/log/_dev/test/pipeline/test-x.log": "line",
            "somewhere/sample-expected.json": "{}",
            "data/renamed.json": '{\n  "expected": [\n    {}\n  ]\n}',
            "data/fine.json": '{"expected_count": 3}',
            "src/ok.py": "x = 1",
        },
    )
    hits = find_elastic_files(names, _tree_reader(tmp_path))
    assert sorted(h.split(":")[0] for h in hits) == [
        "data/renamed.json",
        "pkg/data_stream/log/_dev/test/pipeline/test-x.log",
        "somewhere/sample-expected.json",
    ]


def test_wazuh_rule_fires_on_bad_trees(tmp_path):
    names = _write(
        tmp_path,
        {
            "rules/0100-x.xml": '<group name="local,">\n<rule id="1"/>\n</group>',
            "decoders/y.xml": '<decoder name="fortigate">\n</decoder>',
            "conf/ossec.conf": "<ossec_config/>",
            "tests/fortigate.ini": "[traffic]\nlog 1 pass = foo\nrule = 1\n",
            "docs/plain.xml": "<root><item/></root>",
            "docs/other.ini": "[section]\nkey = value\n",
        },
    )
    hits = find_wazuh_files(names, _tree_reader(tmp_path))
    assert sorted(h.split(":")[0] for h in hits) == [
        "conf/ossec.conf",
        "decoders/y.xml",
        "rules/0100-x.xml",
        "tests/fortigate.ini",
    ]


def test_uws_rule_fires_outside_allowed_docs(tmp_path):
    names = _write(
        tmp_path,
        {
            "kb/events.md": "Source: https://www.ultimatewindowssecurity.com/securitylog/",
            "notes/other.txt": "Ultimate Windows Security event 4624",
            "THIRD_PARTY.md": "The Ultimate Windows Security knowledge base is not published.",
            "src/ok.py": "x = 1",
        },
    )
    hits = find_uws_content(names, _tree_reader(tmp_path))
    assert sorted(h.split(":")[0] for h in hits) == ["kb/events.md", "notes/other.txt"]


def test_private_planning_docs_are_not_tracked(tracked_names):
    hits = [name for name in tracked_names if PRIVATE_DOCS.match(name)]
    assert not hits, _report("private planning document tracked", hits)


def test_no_references_to_private_planning_docs(text_files):
    hits = []
    for name, lines in text_files:
        for number, line in enumerate(lines, 1):
            for match in PRIVATE_REFERENCE.finditer(line):
                hits.append(f"{name}:{number}: {match.group(0)!r}")
    assert not hits, _report("reference to a private planning document", hits)


@pytest.mark.parametrize(
    "line",
    [
        "See SPEC 4.4.1.",
        "(plan Task 25)",
        "Task 26 adds it",
        "SC #16",
        "Checkpoint 6",
        "docs/acceptance/",
    ],
)
def test_private_reference_rule_fires(line):
    assert PRIVATE_REFERENCE.search(line)


def test_private_reference_rule_ignores_windows_task_category():
    assert not PRIVATE_REFERENCE.search("Task 12546 and Keywords 0x8010000000000000")
