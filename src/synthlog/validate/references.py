"""Load the reference lines of a profile: its sample files, filtered by `provenance.select`."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from synthlog.errors import InputError
from synthlog.models.validation import SampleUse
from synthlog.profiles.schema import KvBody, Profile
from synthlog.render.formats.kv import to_text
from synthlog.samples import refs
from synthlog.validate.parsers import envelope
from synthlog.validate.parsers.kv import KvPair, KvParseError, parse_kv


@dataclass(frozen=True)
class ParsedLine:
    envelope: str
    pairs: list[KvPair]


def parse_line(line: str, body: KvBody) -> ParsedLine:
    """Split off the envelope and parse the KV body; raises KvParseError."""
    found = envelope.split(line)
    return ParsedLine(found.type, parse_kv(found.body, body))


@dataclass
class Reference:
    uses: list[SampleUse] = field(default_factory=list)
    lines: list[ParsedLine] = field(default_factory=list)  # selected lines only
    raw: list[str] = field(default_factory=list)  # the same lines as written in the sample
    warnings: list[str] = field(default_factory=list)


def _matches(parsed: ParsedLine, select: dict[str, str]) -> bool:
    first: dict[str, str] = {}
    for pair in parsed.pairs:
        first.setdefault(pair.key, pair.value)
    return all(first.get(key) == value for key, value in select.items())


def load_reference(profile: Profile, body: KvBody, samples_dir: Path) -> Reference:
    """Resolve every sample ref, parse its lines and keep those matching `select`."""
    select = {key: to_text(value) for key, value in profile.provenance.select.items()}
    result = Reference()
    for ref in profile.provenance.samples:
        path = refs.resolve(ref, samples_dir)  # InputError carries the fetch hint
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise InputError(f"cannot read sample {path}: {exc}", path=str(path)) from exc
        total = selected = 0
        bad: list[str] = []
        for number, raw in enumerate(text.split("\n"), start=1):
            line = raw.rstrip("\r")
            if not line.strip():
                continue
            total += 1
            try:
                parsed = parse_line(line, body)
            except KvParseError as exc:
                bad.append(f"line {number}: {exc}")
                continue
            if _matches(parsed, select):
                selected += 1
                result.lines.append(parsed)
                result.raw.append(line)
        if bad:
            result.warnings.append(f"{ref}: {len(bad)} line(s) could not be parsed, e.g. {bad[0]}")
        result.uses.append(SampleUse(ref=ref, lines=total, selected=selected, unparsed=len(bad)))
    return result
