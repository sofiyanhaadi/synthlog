"""Textual rewrite of a validated profile file into an approved one.

The file is edited line by line so comments, flow style and every other byte stay as written.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import date

from synthlog.errors import InputError

_STATUS = re.compile(r"(?m)^status:[ \t]*validated([ \t]*(?:#[^\r\n]*)?)(?=\r?\n|\Z)")
_PROVENANCE = re.compile(r"^provenance:[ \t]*(?:#.*)?$")
_LINE = re.compile(r"[^\n]*\n|[^\n]+")
_REVIEWED = re.compile(r"^(\s+)reviewed_by:")
_REVIEWED_LINE = re.compile(r"(?m)^[ \t]+reviewed_by:[^\n]*(?:\n|\Z)")


def content_digest(text: str) -> str:
    """SHA-256 of a profile as approved: line endings normalized, the reviewed_by line left out.

    approve records this in `reviewed_by.sha256`; any later edit to the file (other than the
    reviewed_by line itself) changes it, which marks the approval as stale.
    """
    body = _REVIEWED_LINE.sub("", text.replace("\r\n", "\n"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def approval_state(text: str, status: str, recorded: str | None) -> str | None:
    """`intact`, `modified` or `unhashed` for approved profiles; None otherwise."""
    if status != "approved":
        return None
    if recorded is None:
        return "unhashed"
    return "intact" if content_digest(text) == recorded else "modified"


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def approve_text(text: str, reviewer: str, today: date) -> str:
    """Set `status: approved` and `provenance.reviewed_by`; raises InputError if not possible."""
    new, count = _STATUS.subn(r"status: approved\1", text, count=1)
    if not count:
        raise InputError("no top-level 'status: validated' line to rewrite")
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = _LINE.findall(new)  # split on LF only, so odd characters never break a line
    start = next((i for i, ln in enumerate(lines) if _PROVENANCE.match(ln.rstrip("\r\n"))), None)
    if start is None:
        raise InputError("cannot find a block-style 'provenance:' section to add reviewed_by to")
    end = start + 1  # first line after the block: the next top-level key
    while end < len(lines):
        body = lines[end].strip()
        if body and not body.startswith("#") and _indent(lines[end]) == 0:
            break
        end += 1
    block = lines[start + 1 : end]
    trail = _trailing_blank(block)
    core, tail = block[: len(block) - trail], block[len(block) - trail :]
    children = [ln for ln in core if ln.strip() and not ln.lstrip().startswith("#")]
    if not children:
        raise InputError("'provenance:' section is empty")
    pad = " " * min(_indent(ln) for ln in children)
    kept: list[str] = []
    skipping = False  # inside an existing multi-line reviewed_by entry
    for ln in core:
        if skipping and (not ln.strip() or _indent(ln) > len(pad)):
            continue
        skipping = False
        if (m := _REVIEWED.match(ln)) and len(m.group(1)) == len(pad):
            skipping = True
            continue
        kept.append(ln)
    if kept and not kept[-1].endswith(("\n", "\r")):
        kept[-1] += newline
    head, rest = "".join(lines[: start + 1] + kept), "".join(tail + lines[end:])
    digest = content_digest(head + rest)  # the reviewed_by line is not part of the digest
    name = json.dumps(reviewer, ensure_ascii=False)
    entry = f"{pad}reviewed_by: {{name: {name}, date: {today}, sha256: {digest}}}"
    return head + entry + newline + rest


def _trailing_blank(block: list[str]) -> int:
    """Count of blank and column-0 comment lines at the end of the block."""
    n = 0
    for ln in reversed(block):
        if ln.strip() and not ln.startswith("#"):
            break
        n += 1
    return n


def clean_reviewer(name: str) -> str:
    cleaned = name.strip()
    if not cleaned:
        raise InputError("reviewer name must not be empty")
    if any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
        raise InputError("reviewer name must not contain control characters")
    return cleaned
