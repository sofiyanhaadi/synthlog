"""Find message templates in free-text log lines: deterministic, no LLM, no network.

A line is cut into words, values (addresses, numbers, times, quoted text) and the separators
between them. Lines with the same separators that say the same thing become one template: a word
all of them share is text, everything else is a field, named after the word in front of it
(`bytes 148` gives `bytes`, `to inside:10.0.0.1/53` gives `to_word`, `to_ip`, `to_port`).

Cisco-style messages carry a tag, `%ASA-6-302013`, with a severity and a message ID. The tag and
all before it are the prefix every message shares, and only lines with one ID are compared.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

TAG = re.compile(r"%([A-Z]\w*(?:-[A-Za-z]\w*)*)-([0-7])-(\w+)")
_SIMILAR = 0.7  # share of equal words that makes two untagged lines the same message
# text time -> strftime pattern
TIMES = (
    (
        re.compile(r"[A-Z][a-z]{2} [ \d]\d \d{4} \d{2}:\d{2}:\d{2}\.\d{3}(?!\d)"),
        "%b %d %Y %H:%M:%S.%L",
    ),
    (re.compile(r"[A-Z][a-z]{2} [ \d]\d \d{4} \d{2}:\d{2}:\d{2}"), "%b %d %Y %H:%M:%S"),
    (re.compile(r"[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}"), "%b %d %H:%M:%S"),
    (re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?=Z)"), "%Y-%m-%dT%H:%M:%S"),
    (re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{4}"), "%Y-%m-%dT%H:%M:%S%z"),
    (re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}"), "%Y-%m-%d %H:%M:%S"),
    (re.compile(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}"), "%Y/%m/%d %H:%M:%S"),
)
_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![\w:])")
_IPV6 = re.compile(r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f.]*){2,}")
_DURATION = re.compile(r"\d+:\d{2}:\d{2}(?![\w:])")
_QUOTED = re.compile(r'"([^"]*)"')
_WORD = re.compile(r"\w+(?:[.\-@\\]+\w+)*")
_JOINER = re.compile(r"[\s:=<(\[\"'|]*")
# words that say where a value is, not what it is
_WEAK = frozenset("a an and at by for from in is of on or the to was with".split())
_KIND_NAMES = {"ip": "ip", "int": "number", "str": "text"}


@dataclass(frozen=True)
class Token:
    kind: str  # sep, word, int, ip, time, duration, hex, mac or str (quoted text)
    text: str


@dataclass(frozen=True)
class Slot:
    """A part of a template: fixed text, or a field with the value each line has there."""

    text: str = ""
    name: str | None = None
    kind: str = "word"
    values: tuple[str, ...] = ()


@dataclass
class Message:
    """One message template and the lines (by index) it came from."""

    message_id: str | None
    slots: list[Slot]
    lines: list[int]


@dataclass
class Mined:
    prefix: list[Slot]
    messages: list[Message]
    used: list[int]  # lines with the common prefix, in order; prefix slots have their values
    kept: list[int]  # the used lines `select` keeps; the messages are made of these
    levels: list[str] = field(default_factory=list)  # severity digit per used line (tagged only)


def _ipv6(text: str, at: int) -> str | None:
    match = _IPV6.match(text, at)
    if match is None or (at and (text[at - 1].isalnum() or text[at - 1] in ":_")):
        return None
    for found in (match[0], match[0].rstrip(".:")):
        try:
            ipaddress.IPv6Address(found)
        except ValueError:
            continue
        return found
    return None


def _word_kind(text: str) -> str:
    if text.isascii() and text.isdigit():
        return "int"
    if re.fullmatch(r"0x[0-9A-Fa-f]+", text):
        return "hex"
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return "word"
    return "ip"


def tokenize(text: str) -> list[Token]:
    """`text` as alternating separators and values; joined again they give `text`."""
    out: list[Token] = []

    def add(kind: str, part: str) -> None:
        if kind == "sep" and out and out[-1].kind == "sep":
            part = out.pop().text + part
        out.append(Token(kind, part))

    at = 0
    while at < len(text):
        fresh = at == 0 or not (text[at - 1].isalnum() or text[at - 1] == "_")
        if quoted := _QUOTED.match(text, at):
            add("sep", '"')
            add("str", quoted[1])
            add("sep", '"')
            at = quoted.end()
            continue
        found: tuple[str, str] | None = None
        if fresh:
            for pattern, _ in TIMES:
                if match := pattern.match(text, at):
                    found = ("time", match[0])
                    break
            else:
                if match := _MAC.match(text, at):
                    found = ("mac", match[0])
                elif match := _DURATION.match(text, at):
                    found = ("duration", match[0])
                elif address := _ipv6(text, at):
                    found = ("ip", address)
        if found is None and (match := _WORD.match(text, at)):
            found = (_word_kind(match[0]), match[0])
        if found is None:
            found = ("sep", text[at])
        add(*found)
        at += len(found[1])
    return out


def _separators(tokens: Sequence[Token]) -> tuple[str | None, ...]:
    return tuple(t.text if t.kind == "sep" else None for t in tokens)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def _similar(a: Sequence[Token], b: Sequence[Token]) -> bool:
    pairs = [(x, y) for x, y in zip(a, b, strict=True) if x.kind == "word" or y.kind == "word"]
    return not pairs or sum(x == y for x, y in pairs) / len(pairs) >= _SIMILAR


def _slots(rows: list[list[Token]]) -> list[Slot]:
    """The template of lines with the same separators."""
    slots: list[Slot] = []
    used: set[str] = set()
    anchor, gap = "", ""  # the last fixed word, and the text between it and the field
    direct = False  # nothing but punctuation between them
    previous = ""
    for column in zip(*rows, strict=True):
        first = column[0]
        if first.kind == "sep" or (all(t == first for t in column) and first.kind == "word"):
            if slots and slots[-1].name is None:
                slots[-1] = Slot(slots[-1].text + first.text)
            else:
                slots.append(Slot(first.text))
            if first.kind == "word":
                anchor, gap, direct = _slug(first.text), "", True
            else:
                gap += first.text
                direct = direct and _JOINER.fullmatch(first.text) is not None
            continue
        kinds = {t.kind for t in column}
        kind = kinds.pop() if len(kinds) == 1 else "word"
        label = _KIND_NAMES.get(kind, kind)
        if kind == "int" and previous in ("ip", "word") and gap[-1:] in ("/", "("):
            label = "port"
        if anchor and direct and anchor not in _WEAK:
            base = anchor
        else:
            base = f"{anchor}_{label}" if anchor else label
        if base[0].isdigit():
            base = f"n{base}"
        name, n = base, 2
        while name in used:
            name, n = f"{base}{n}", n + 1
        used.add(name)
        slots.append(Slot(name=name, kind=kind, values=tuple(t.text for t in column)))
        previous, gap, direct = kind, "", False
    return slots


def _prefix_slots(rows: list[list[Token]]) -> list[Slot]:
    """The shared start of tagged lines: time, host name and process ID get their usual names."""
    slots: list[Slot] = []
    host_next = used_pid = False
    count = 0
    for column in zip(*rows, strict=True):
        first = column[0]
        values = tuple(t.text for t in column)
        if first.kind == "sep":
            slots.append(Slot(first.text))
            continue
        kinds = {t.kind for t in column}
        kind = kinds.pop() if len(kinds) == 1 else "word"
        if kind == "time" and not any(s.name == "time" for s in slots):
            slots.append(Slot(name="time", kind="time", values=values))
            host_next = True
            continue
        if host_next and kind in ("word", "ip"):
            name = "hostname"
        elif kind == "int" and not used_pid and slots and slots[-1].text.endswith("["):
            name, used_pid = "pid", True
        elif kind == "word" and len(set(values)) == 1:
            slots.append(Slot(values[0]))
            continue
        else:
            count += 1
            name = f"header{count}"
        host_next = False
        slots.append(Slot(name=name, kind=kind, values=values))
    return slots


def mine(lines: Sequence[str], select: Mapping[str, str] | None = None) -> Mined | None:
    """Templates of `lines` (message bodies, without a syslog header); None when there is none.

    When more than half of the lines carry a `%NAME-severity-ID` tag, lines without one are left
    out. Lines whose prefix is built differently from the most common one are left out too.
    `select` keeps the lines whose prefix fields have these values; a name that is not a field
    of the prefix raises KeyError.
    """
    tags = [TAG.search(line) for line in lines]
    if not lines:
        return None
    tagged = sum(t is not None for t in tags) * 2 > len(lines)
    heads: dict[int, list[Token]] = {}
    rests: dict[int, list[Token]] = {}
    for i, line in enumerate(lines):
        tag = tags[i]
        if tagged:
            if tag is None:
                continue
            after = re.match(r"\s*:?\s*", line[tag.end() :])
            assert after is not None
            heads[i] = [*tokenize(line[: tag.start()]), Token("sep", "%"), Token("sep", after[0])]
            rests[i] = tokenize(line[tag.end() + after.end() :])
        else:
            tokens = tokenize(line)
            split = 0
            if tokens and tokens[0].kind == "time":
                split = 2 if len(tokens) > 1 and tokens[1].kind == "sep" else 1
            heads[i], rests[i] = tokens[:split], tokens[split:]
    shape, _ = Counter(_separators(h) for h in heads.values()).most_common(1)[0]
    used = [i for i, h in heads.items() if _separators(h) == shape]
    levels: list[str] = []
    if tagged:
        found = [t for i in used if (t := tags[i]) is not None]
        levels = [t[2] for t in found]
        names = tuple(t[1] for t in found)
        prefix = _prefix_slots([heads[i][:-2] for i in used])
        prefix.append(Slot("%"))
        prefix.append(
            Slot(names[0]) if len(set(names)) == 1 else Slot(name="facility", values=names)
        )
        prefix += [
            Slot("-"),
            Slot(name="level", kind="int", values=tuple(levels)),
            Slot("-"),
            Slot(name="message_id", values=tuple(t[3] for t in found)),
            Slot(heads[used[0]][-1].text),
        ]
    else:
        prefix = _prefix_slots([heads[i] for i in used])

    values = {s.name: dict(zip(used, s.values, strict=True)) for s in prefix if s.name}
    kept = [i for i in used if all(values[k][i] == v for k, v in (select or {}).items())]
    groups: dict[tuple[object, ...], list[list[int]]] = {}
    for i in kept:
        tag = tags[i]
        message_id = tag[3] if tagged and tag is not None else None
        variants = groups.setdefault((message_id, _separators(rests[i])), [])
        for group in variants:
            if tagged or _similar(rests[group[0]], rests[i]):
                group.append(i)
                break
        else:
            variants.append([i])
    messages = [
        Message(
            message_id=str(key[0]) if key[0] is not None else None,
            slots=_slots([rests[i] for i in group]) if rests[group[0]] else [],
            lines=group,
        )
        for key, variants in groups.items()
        for group in variants
    ]
    messages.sort(key=lambda m: m.lines[0])
    return Mined(prefix=prefix, messages=messages, used=used, kept=kept, levels=levels)
