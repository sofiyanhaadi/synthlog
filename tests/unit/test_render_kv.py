"""KV body, envelope and value resolution in the render engine."""

from __future__ import annotations

import random
from datetime import UTC, datetime
from typing import Any

import pytest

from synthlog.env.lab_default import Device
from synthlog.errors import InputError
from synthlog.profiles.schema import KvBody, Profile
from synthlog.render.engine import Engine
from synthlog.render.formats.kv import KvItem, format_kv

WHEN = datetime(2026, 11, 30, 7, 0, 0, tzinfo=UTC)
DEVICE = Device(
    id="fgt-lab-01", hostname="FGT-LAB-01", serial="FGT0123456789AB", source_ip="192.0.2.5"
)
ACTIVITY: dict[str, Any] = {"src.ip": "198.51.100.1", "cve": None, "url": "/x y"}


def items(*specs: tuple) -> list[KvItem]:
    return [KvItem(name, typ, quote, value) for name, typ, quote, value in specs]


def kv(items_: list[KvItem], **body: Any) -> str:
    return format_kv(KvBody(type="kv", **body), items_)


def make_profile(**overrides: Any) -> Profile:
    data: dict[str, Any] = {
        "id": "acme.box.log",
        "vendor": "Acme",
        "product": "Box",
        "log_type": "log",
        "provenance": {"samples": ["synthlog:samples/x.log"]},
        "format": {"body": {"type": "kv"}},
        "fields": [{"name": "a", "const": "1"}],
    }
    data.update(overrides)
    return Profile.model_validate(data)


def render(profile: Profile, seed: int = 1, activity: dict[str, Any] | None = None) -> str:
    engine = Engine(profile, random.Random(seed))
    return engine.render(DEVICE, activity or ACTIVITY, WHEN).line


# --- kv body ----------------------------------------------------------------------------------


def test_auto_quotes_only_when_needed():
    out = kv(
        items(
            ("a", "str", "auto", "plain"),
            ("b", "str", "auto", ""),
            ("c", "str", "auto", "has space"),
            ("d", "str", "auto", "x=y"),
            ("e", "str", "auto", 'q"q'),
        )
    )
    assert out == 'a=plain b="" c="has space" d="x=y" e="q\\"q"'


def test_auto_quotes_pair_separator():
    out = kv(items(("a", "str", "auto", "x;y"), ("b", "str", "auto", "z")), pair_sep=";")
    assert out == 'a="x;y";b=z'


def test_strings_mode_quotes_str_fields_only():
    out = kv(
        items(("a", "str", "auto", "x"), ("b", "int", "auto", 5), ("c", "ip", "auto", "1.2.3.4")),
        quote_mode="strings",
    )
    assert out == 'a="x" b=5 c=1.2.3.4'


def test_always_and_never_modes():
    row = items(("a", "str", "auto", "x y"), ("b", "int", "auto", 5))
    assert kv(row, quote_mode="always") == 'a="x y" b="5"'
    assert kv(row, quote_mode="never") == "a=x y b=5"


def test_per_field_quote_overrides_mode():
    row = items(("a", "str", "never", "x y"), ("b", "int", "always", 5))
    assert kv(row, quote_mode="strings") == 'a=x y b="5"'
    assert kv(row, quote_mode="never") == 'a=x y b="5"'


def test_escape_applies_inside_quotes_only_and_in_one_pass():
    row = items(("a", "str", "always", 'a"b\\c'), ("b", "str", "never", 'a"b'))
    out = kv(row, escape={'"': '\\"', "\\": "\\\\"})
    assert out == 'a="a\\"b\\\\c" b=a"b'


def test_prefix_suffix_assign_and_none_value():
    out = kv(
        items(("a", "str", "auto", "1"), ("b", "str", "auto", None)),
        prefix="[",
        suffix="]",
        assign=":",
        pair_sep=",",
    )
    assert out == '[a:1,b:""]'


BRACKET: dict[str, Any] = {
    "quote_mode": "always",
    "pair_sep": "; ",
    "assign": ":",
    "prefix": "[",
    "suffix": "]",
    "escape": {"\\": "\\\\", '"': '\\"', "]": "\\]"},
}


def test_bracket_style_quotes_everything_and_escapes_quote_backslash_bracket():
    row = items(
        ("a", "int", "auto", 5),
        ("b", "str", "auto", 'say "hi"; ok'),
        ("c", "str", "auto", "x]"),
        ("d", "str", "auto", "C:\\tmp\\"),
        ("e", "str", "auto", ""),
    )
    out = kv(row, **BRACKET)
    assert out == r'[a:"5"; b:"say \"hi\"; ok"; c:"x\]"; d:"C:\\tmp\\"; e:""]'


def test_bracket_style_semicolon_is_not_escaped():
    assert kv(items(("a", "str", "auto", "p;q; r")), **BRACKET) == '[a:"p;q; r"]'


def test_bracket_style_through_the_engine_with_an_rfc5424_header():
    p = make_profile(
        format={
            "envelope": {"type": "rfc5424", "facility": 16, "app_name": {"const": "CheckPoint"}},
            "body": {"type": "kv", **BRACKET},
        },
        fields=[{"name": "a", "const": "x]"}, {"name": "b", "from": "activity.cve"}],
    )
    assert render(p) == ('<134>1 2026-11-30T07:00:00Z FGT-LAB-01 CheckPoint - - [a:"x\\]"; b:""]')


# --- envelope ---------------------------------------------------------------------------------


def test_pri_with_fixed_severity():
    p = make_profile(
        format={"envelope": {"type": "pri", "facility": 23, "severity": 1}, "body": {"type": "kv"}}
    )
    assert render(p).startswith("<185>")


def test_pri_with_severity_from_mapped_field():
    p = make_profile(
        format={
            "envelope": {
                "type": "pri",
                "facility": 1,
                "severity": {"from": "event.level", "map": {"warning": 4, "info": 6}},
            },
            "body": {"type": "kv"},
        },
        fields=[{"name": "level", "const": "warning"}],
    )
    assert render(p) == "<12>level=warning"


def test_bad_severity_value_is_input_error():
    p = make_profile(
        format={
            "envelope": {"type": "pri", "severity": {"from": "event.level"}},
            "body": {"type": "kv"},
        },
        fields=[{"name": "level", "const": "weird"}],
    )
    with pytest.raises(InputError):
        render(p)


def test_every_body_type_is_supported():
    for body in ({"type": "kv"}, {"type": "csv"}, {"type": "cef"}, {"type": "leef"}):
        assert Engine(make_profile(format={"body": body}), random.Random(1))


def test_unknown_representation():
    with pytest.raises(InputError, match="unknown representation"):
        Engine(make_profile(), random.Random(1), "nope")


# --- value resolution -------------------------------------------------------------------------


def test_required_none_renders_empty_and_optional_none_is_omitted():
    p = make_profile(
        fields=[
            {"name": "req", "from": "activity.cve"},
            {"name": "opt", "from": "activity.cve", "optional": True},
            {"name": "end", "const": "z"},
        ]
    )
    assert render(p) == 'req="" end=z'


def test_default_and_map():
    p = make_profile(
        fields=[
            {"name": "a", "from": "activity.cve", "default": "none"},
            {"name": "b", "const": 1, "map": {"1": "one"}},
            {"name": "c", "const": 2, "map": {"1": "one"}},
        ]
    )
    assert render(p) == "a=none b=one c=2"


def test_omit_prob_extremes():
    fields = [
        {"name": "x", "const": "1", "optional": True, "omit_prob": 1.0},
        {"name": "y", "const": "2"},
    ]
    assert render(make_profile(fields=fields)) == "y=2"
    fields[0]["omit_prob"] = 0.0
    assert render(make_profile(fields=fields)) == "x=1 y=2"


def test_template_and_event_reference_in_dependency_order():
    p = make_profile(
        fields=[
            {"name": "msg", "template": "host {h} saw {n}"},
            {"name": "copy", "from": "event.n"},
            {"name": "h", "from": "device.hostname"},
            {"name": "n", "const": 7},
        ]
    )
    assert render(p) == 'msg="host FGT-LAB-01 saw 7" copy=7 h=FGT-LAB-01 n=7'


def test_include_exclude_and_set_override():
    p = make_profile(
        fields=[{"name": n, "const": n.upper()} for n in "abcd"],
        event_types=[
            {"name": "only_ab", "include": ["a", "b"], "exclude": ["b"], "set": {"a": "OVR"}},
        ],
    )
    assert render(p) == "a=OVR"
    p = make_profile(
        fields=[{"name": n, "const": n.upper()} for n in "abc"],
        event_types=[{"name": "t", "exclude": ["b"]}],
    )
    assert render(p) == "a=A c=C"


def test_enum_alone_chooses_from_values_deterministically():
    p = make_profile(fields=[{"name": "x", "enum": ["p", "q", "r"]}])
    seen = {render(p, seed=s) for s in range(40)}
    assert seen == {"x=p", "x=q", "x=r"}
    assert render(p, seed=3) == render(p, seed=3)


def test_event_type_weights():
    p = make_profile(
        fields=[{"name": "t", "const": "base"}],
        event_types=[
            {"name": "one", "weight": 1, "set": {"t": "one"}},
            {"name": "two", "weight": 1000, "set": {"t": "two"}},
        ],
    )
    engine = Engine(p, random.Random(5))
    names = [engine.render(DEVICE, ACTIVITY, WHEN).event_type for _ in range(50)]
    assert names.count("two") > 40


POOL = [
    {"cve": "CVE-1", "name": "Sig.One", "id": 1, "weight": 1},
    {"cve": "CVE-2", "name": "Sig.Two", "id": 2, "weight": 1},
    {"cve": "CVE-3", "name": "Sig.Three", "id": 3, "weight": 1},
]
STRINGS = {"body": {"type": "kv", "quote_mode": "strings"}}
POOL_FIELDS = [
    {"name": "attack", "pool": "sigs", "attr": "name", "match": {"cve": "activity.cve"}},
    {
        "name": "attackid",
        "pool": "sigs",
        "attr": "id",
        "match": {"cve": "activity.cve"},
        "type": "int",
    },
]


def test_pool_pick_is_shared_between_fields():
    p = make_profile(fields=POOL_FIELDS, pools={"sigs": POOL}, format=STRINGS)
    names = {"Sig.One": "1", "Sig.Two": "2", "Sig.Three": "3"}
    for seed in range(30):
        line = render(p, seed=seed)  # cve None: no filter, all items are candidates
        attack = line.split('attack="')[1].split('"')[0]
        assert line.endswith(f"attackid={names[attack]}")


def test_pool_match_filters_by_context_value():
    p = make_profile(fields=POOL_FIELDS, pools={"sigs": POOL}, format=STRINGS)
    for seed in range(10):
        assert render(p, seed, {"cve": "CVE-2"}) == 'attack="Sig.Two" attackid=2'
    assert render(p, 1, {"cve": "CVE-404"}) == 'attack="" attackid='


def test_pool_weights_bias_the_pick():
    pool = [{"name": "rare", "weight": 1}, {"name": "common", "weight": 1000}]
    p = make_profile(fields=[{"name": "n", "pool": "sigs", "attr": "name"}], pools={"sigs": pool})
    picks = [render(p, seed=s) for s in range(30)]
    assert picks.count("n=common") > 25


def test_same_seed_same_output():
    p = make_profile(
        fields=POOL_FIELDS + [{"name": "r", "gen": "hex", "args": {"length": 6}}],
        pools={"sigs": POOL},
    )
    assert render(p, 9) == render(p, 9)
