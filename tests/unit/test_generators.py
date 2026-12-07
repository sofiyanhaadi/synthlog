"""Value generators."""

from __future__ import annotations

import ipaddress
import random
import re
import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest

from synthlog.errors import InputError
from synthlog.profiles.schema import GENERATORS, ValueSpec
from synthlog.render.generators import _FUNCS, GenState, generate, tz_from_offset

T = datetime(2026, 11, 30, 7, 0, 5, 123456, tzinfo=UTC)


def state(seed: int = 1, local_tz=UTC, counters=None, device_id="d1") -> GenState:
    return GenState(
        rng=random.Random(seed),
        time=T,
        device_id=device_id,
        local_tz=local_tz,
        counters={} if counters is None else counters,
        field="f",
    )


def gen(name: str, st: GenState | None = None, fmt: str | None = None, **args):
    spec = ValueSpec(gen=name, args=args, fmt=fmt)
    return generate(spec, st or state())


def test_every_schema_generator_is_implemented():
    assert set(_FUNCS) == GENERATORS


def test_time_generators():
    plus7 = timezone(timedelta(hours=7))
    st = state(local_tz=plus7)
    assert gen("time.local", st) == "2026-11-30T14:00:05"
    assert gen("time.local", st, fmt="%H:%M:%S") == "14:00:05"
    assert gen("time.utc", st) == "2026-11-30T07:00:05"
    assert gen("time.utc", st, fmt="%Y-%m-%d") == "2026-11-30"
    assert gen("time.iso", st) == "2026-11-30T07:00:05.123Z"
    assert gen("time.iso_local", st) == "2026-11-30T14:00:05.123+07:00"
    assert gen("time.iso_local", state(local_tz=timezone(timedelta(hours=-5, minutes=-30)))) == (
        "2026-11-30T01:30:05.123-05:30"
    )
    assert gen("time.iso_local") == "2026-11-30T07:00:05.123+00:00"


def test_epoch_generators():
    s = int(T.timestamp())
    assert gen("time.epoch_s") == s
    assert gen("time.epoch_ms") == s * 1000 + 123
    ns = gen("time.epoch_ns")
    assert isinstance(ns, int)
    assert ns // 1000 == s * 1_000_000 + 123456  # microseconds kept
    assert len({gen("time.epoch_ns", state(i)) for i in range(20)}) > 1


def test_uuid_is_v4_and_deterministic():
    value = gen("uuid")
    parsed = uuid.UUID(value)
    assert parsed.version == 4 and parsed.variant == uuid.RFC_4122
    assert value == gen("uuid") != gen("uuid", state(2))


def test_counter_is_per_device_and_starts_at_arg():
    counters: dict = {}
    a = state(counters=counters, device_id="a")
    b = state(counters=counters, device_id="b")
    assert [gen("counter", a) for _ in range(3)] == [1, 2, 3]
    assert gen("counter", b) == 1
    c = state(counters={}, device_id="c")
    assert [gen("counter", c, start=100) for _ in range(2)] == [100, 101]


def test_int_hex_ip():
    st = state()
    values = [gen("int", st, min=5, max=7) for _ in range(50)]
    assert set(values) == {5, 6, 7}
    assert re.fullmatch(r"[0-9a-f]{12}", gen("hex", length=12))
    net = ipaddress.ip_network("203.0.113.0/28")
    for _ in range(30):
        assert ipaddress.ip_address(gen("ip", st, cidr="203.0.113.0/28")) in net
    assert ipaddress.ip_address(gen("ip")) in ipaddress.ip_network("192.0.2.0/24")


def test_bad_arguments():
    with pytest.raises(InputError):
        gen("int", min=5, max=1)
    with pytest.raises(InputError):
        gen("hex", length=0)
    with pytest.raises(InputError):
        gen("ip", cidr="nope")
    with pytest.raises(InputError):
        gen("int", min="a")


def test_tz_from_offset():
    assert tz_from_offset("+0700").utcoffset(None).total_seconds() == 7 * 3600
    assert tz_from_offset("-05:30").utcoffset(None).total_seconds() == -(5.5 * 3600)
    with pytest.raises(InputError):
        tz_from_offset("UTC+7")
