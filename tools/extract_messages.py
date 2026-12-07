"""Dev tool: read Windows event message templates from the local machine into a data file.

Usage (Windows only; read-only, needs no elevation):

    python tools/extract_messages.py Microsoft-Windows-Security-Auditing 4624 4625 4648 4672 4720

It runs `wevtutil gp <provider> /ge:true /gm:true`, keeps the templates of the listed event IDs
(every version of each), and writes them to src/synthlog/data/windows_messages.json:

    {"<provider>": {"messages": {"<event id>": {"<version>": "<template>"}},
                    "parameters": {"<nnnn>": "<text>"}}}

Templates use `%1`..`%n` for the EventData values, in EventData order. Line breaks are stored as
LF; the renderer writes them as CRLF, as Windows does. `%%nnnn` values inside an event (for
example `%%2313`) are parameter messages from the provider's parameter file (`msobjs.dll` for
Security), which `wevtutil` does not list. For every `%%nnnn` found under `--scan` paths the
tool reads that text with the Windows `FormatMessage` API and stores it under `parameters`.
Only the listed events and the referenced parameters are kept, never the whole provider.

An existing output file is updated in place: only the given provider's listed events change.
A provider that is not installed (for example Sysmon on a machine without it) is reported and
skipped.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "src" / "synthlog" / "data" / "windows_messages.json"
DEFAULT_SCAN = [
    ROOT / "profiles" / "microsoft",
    ROOT / "samples" / "windows" / "security",
    ROOT / "samples" / "windows" / "sysmon",
    ROOT / "samples" / "windows" / "wazuh_eventchannel",
]
PARAMETER_RE = re.compile(r"%%(\d+)")
LOAD_LIBRARY_AS_DATAFILE = 0x2
FORMAT_MESSAGE_FROM_HMODULE = 0x800
FORMAT_MESSAGE_IGNORE_INSERTS = 0x200


def run_wevtutil(provider: str) -> str:
    """`wevtutil gp` output for `provider`; exits with a message when it is not installed."""
    proc = subprocess.run(
        ["wevtutil", "gp", provider, "/ge:true", "/gm:true"],
        capture_output=True,
        text=True,
        encoding="cp1252",  # wevtutil writes the ANSI code page (the apostrophe is 0x92)
        errors="replace",
    )
    if proc.returncode != 0:
        detail = (proc.stdout + proc.stderr).strip().replace("\n", " ")
        raise SystemExit(f"provider '{provider}' not available on this machine: {detail}")
    return proc.stdout


def parse_events(text: str) -> tuple[dict[tuple[int, int], str], str | None]:
    """Templates by (event id, version), and the provider's parameter file (if listed).

    The `events:` section is the last one; an `event:` block lists `value`, `version`, ... and
    ends with `message:`, whose text runs over several lines up to the next `  event:`.
    """
    text = text.replace("\r\n", "\n")
    parameter_file = None
    if m := re.search(r"(?m)^parameterFileName:[ \t]*(.*)$", text):
        parameter_file = m.group(1).strip() or None
    head, sep, events = text.partition("\nevents:\n")
    if not sep:
        return {}, parameter_file
    found: dict[tuple[int, int], str] = {}
    for block in re.split(r"(?m)^  event:\n", events)[1:]:
        value = re.search(r"(?m)^    value: (\d+)$", block)
        version = re.search(r"(?m)^    version: (\d+)$", block)
        message = re.search(r"(?ms)^    message: ?(.*)\Z", block)
        if value and version and message:
            found[(int(value.group(1)), int(version.group(1)))] = message.group(1).rstrip()
    return found, parameter_file


def used_parameters(paths: list[Path]) -> set[int]:
    """Every `%%nnnn` number written in the text files under `paths`."""
    found: set[int] = set()
    for base in paths:
        files = [base] if base.is_file() else sorted(p for p in base.rglob("*") if p.is_file())
        for path in files:
            if path.suffix.lower() in {".yaml", ".yml", ".json"}:
                found |= {int(n) for n in PARAMETER_RE.findall(path.read_text("utf-8", "replace"))}
    return found


def read_parameters(parameter_file: str, numbers: set[int]) -> dict[str, str]:
    """Parameter message texts from `parameter_file` (Windows only; read-only)."""
    import ctypes
    import os
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LoadLibraryExW.restype = wintypes.HMODULE
    kernel.LoadLibraryExW.argtypes = [wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD]
    kernel.FreeLibrary.argtypes = [wintypes.HMODULE]
    kernel.FormatMessageW.restype = wintypes.DWORD
    kernel.FormatMessageW.argtypes = [
        wintypes.DWORD,
        wintypes.LPCVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.LPCVOID,
    ]
    path = os.path.expandvars(parameter_file)
    module = kernel.LoadLibraryExW(path, None, LOAD_LIBRARY_AS_DATAFILE)
    if not module:
        raise SystemExit(f"cannot open parameter file {parameter_file}")
    out: dict[str, str] = {}
    buffer = ctypes.create_unicode_buffer(4096)
    for number in sorted(numbers):
        size = kernel.FormatMessageW(
            FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
            module,
            number,
            0,
            buffer,
            len(buffer),
            None,
        )
        if size:
            out[str(number)] = buffer.value.replace("\r\n", "\n").rstrip()
    kernel.FreeLibrary(module)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("provider", help="e.g. Microsoft-Windows-Security-Auditing")
    parser.add_argument("events", nargs="+", type=int, help="event IDs to keep")
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument(
        "--scan",
        type=Path,
        action="append",
        help="file or folder searched for %%nnnn parameter references (default: profiles, samples)",
    )
    args = parser.parse_args()
    if sys.platform != "win32":
        raise SystemExit("this tool needs Windows (wevtutil)")
    templates, parameter_file = parse_events(run_wevtutil(args.provider))
    wanted = set(args.events)
    messages: dict[str, dict[str, str]] = {}
    for (event_id, version), text in sorted(templates.items()):
        if event_id in wanted:
            messages.setdefault(str(event_id), {})[str(version)] = text
    missing = sorted(wanted - {int(i) for i in messages})
    if missing:
        print(f"no template found for event(s): {', '.join(map(str, missing))}", file=sys.stderr)
    entry: dict[str, dict] = {"messages": messages}
    numbers = used_parameters(args.scan or DEFAULT_SCAN)
    if parameter_file and numbers:
        entry["parameters"] = read_parameters(parameter_file, numbers)
    data = json.loads(args.out.read_text("utf-8")) if args.out.is_file() else {}
    kept = data.get(args.provider, {})
    kept_messages = {**kept.get("messages", {}), **messages}
    entry["messages"] = dict(sorted(kept_messages.items(), key=lambda kv: int(kv[0])))
    merged = {**kept.get("parameters", {}), **entry.get("parameters", {})}
    entry["parameters"] = dict(sorted(merged.items(), key=lambda kv: int(kv[0])))
    data[args.provider] = entry
    args.out.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=1, ensure_ascii=False) + "\n"
    args.out.write_text(text, encoding="utf-8", newline="\n")
    versions = {k: sorted(v) for k, v in messages.items()}
    print(f"{args.provider}: {versions}; {len(entry['parameters'])} parameter message(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
