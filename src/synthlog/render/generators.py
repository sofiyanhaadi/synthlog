"""Value generators named in profiles (`gen:`). All randomness comes from the given rng."""

from __future__ import annotations

import ipaddress
import random
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from typing import Any

from synthlog.errors import InputError
from synthlog.profiles.schema import GENERATORS, ValueSpec

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_OFFSET_RE = re.compile(r"^([+-])(\d{2}):?(\d{2})$")
DEFAULT_FMT = "%Y-%m-%dT%H:%M:%S"


@dataclass
class GenState:
    rng: random.Random
    time: datetime  # event time, timezone-aware UTC
    device_id: str
    local_tz: tzinfo
    counters: dict[tuple[str, str], int]  # shared across events: (device id, field) -> next
    field: str = ""


def tz_from_offset(offset: str) -> tzinfo:
    """tzinfo for an offset such as `+0700` or `-05:30`."""
    match = _OFFSET_RE.match(offset)
    if not match:
        raise InputError(f"invalid timezone offset '{offset}'; expected like +0700")
    delta = timedelta(hours=int(match[2]), minutes=int(match[3]))
    return timezone(-delta if match[1] == "-" else delta)


def _micros(t: datetime) -> int:
    return (t - _EPOCH) // timedelta(microseconds=1)


def _fmt(spec: ValueSpec) -> str:
    return spec.fmt or DEFAULT_FMT


def _time_local(spec: ValueSpec, st: GenState) -> str:
    return st.time.astimezone(st.local_tz).strftime(_fmt(spec))


def _time_utc(spec: ValueSpec, st: GenState) -> str:
    return st.time.astimezone(UTC).strftime(_fmt(spec))


def _time_iso(spec: ValueSpec, st: GenState) -> str:
    t = st.time.astimezone(UTC)
    return f"{t:%Y-%m-%dT%H:%M:%S}.{t.microsecond // 1000:03d}Z"


def _epoch_s(spec: ValueSpec, st: GenState) -> int:
    return _micros(st.time) // 1_000_000


def _epoch_ms(spec: ValueSpec, st: GenState) -> int:
    return _micros(st.time) // 1000


def _epoch_ns(spec: ValueSpec, st: GenState) -> int:
    return _micros(st.time) * 1000 + st.rng.randrange(1000)


def _uuid(spec: ValueSpec, st: GenState) -> str:
    return str(uuid.UUID(int=st.rng.getrandbits(128), version=4))


def _int_arg(spec: ValueSpec, key: str, default: int) -> int:
    value = spec.args.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise InputError(f"generator '{spec.gen}': argument '{key}' must be an integer")
    return value


def _counter(spec: ValueSpec, st: GenState) -> int:
    key = (st.device_id, st.field)
    value = st.counters.get(key, _int_arg(spec, "start", 1))
    st.counters[key] = value + 1
    return value


def _int(spec: ValueSpec, st: GenState) -> int:
    low, high = _int_arg(spec, "min", 0), _int_arg(spec, "max", 65535)
    if low > high:
        raise InputError("generator 'int': min is greater than max")
    return st.rng.randint(low, high)


def _hex(spec: ValueSpec, st: GenState) -> str:
    length = _int_arg(spec, "length", 8)
    if length < 1:
        raise InputError("generator 'hex': length must be at least 1")
    return f"{st.rng.getrandbits(4 * length):0{length}x}"


def _ip(spec: ValueSpec, st: GenState) -> str:
    cidr = str(spec.args.get("cidr", "192.0.2.0/24"))
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise InputError(f"generator 'ip': invalid cidr '{cidr}'") from exc
    size = net.num_addresses
    low, high = (1, size - 1) if size > 2 else (0, size)  # skip network and broadcast
    return str(net.network_address + st.rng.randrange(low, high))


_FUNCS: dict[str, Callable[[ValueSpec, GenState], Any]] = {
    "time.local": _time_local,
    "time.utc": _time_utc,
    "time.iso": _time_iso,
    "time.epoch_s": _epoch_s,
    "time.epoch_ms": _epoch_ms,
    "time.epoch_ns": _epoch_ns,
    "uuid": _uuid,
    "counter": _counter,
    "int": _int,
    "hex": _hex,
    "ip": _ip,
}
assert set(_FUNCS) == GENERATORS  # every schema generator has an implementation


def generate(spec: ValueSpec, state: GenState) -> Any:
    assert spec.gen is not None
    return _FUNCS[spec.gen](spec, state)
