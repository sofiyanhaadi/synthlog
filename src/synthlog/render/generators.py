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


def _shifted(spec: ValueSpec, st: GenState) -> datetime:
    """Event time moved by args `offset_s` (default 0) plus a random 0..`jitter_s` seconds.

    Only draws from the rng when `jitter_s` is given, so profiles without it are unaffected.
    """
    seconds = float(_int_arg(spec, "offset_s", 0))
    if (jitter := _int_arg(spec, "jitter_s", 0)) > 0:
        seconds += st.rng.randrange(jitter)
    return st.time + timedelta(seconds=seconds)


def _time_local(spec: ValueSpec, st: GenState) -> str:
    return _shifted(spec, st).astimezone(st.local_tz).strftime(_fmt(spec))


def _time_utc(spec: ValueSpec, st: GenState) -> str:
    return _shifted(spec, st).astimezone(UTC).strftime(_fmt(spec))


def _time_iso(spec: ValueSpec, st: GenState) -> str:
    t = _shifted(spec, st).astimezone(UTC)
    return f"{t:%Y-%m-%dT%H:%M:%S}.{t.microsecond // 1000:03d}Z"


def _time_iso_local(spec: ValueSpec, st: GenState) -> str:
    t = _shifted(spec, st).astimezone(st.local_tz)
    offset = t.strftime("%z")
    return f"{t:%Y-%m-%dT%H:%M:%S}.{t.microsecond // 1000:03d}{offset[:3]}:{offset[3:]}"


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


def _counter(spec: ValueSpec, st: GenState) -> int | str:
    """Per device and field; with arg `width` the number is zero-padded text (`00042`)."""
    key = (st.device_id, st.field)
    value = st.counters.get(key, _int_arg(spec, "start", 1))
    st.counters[key] = value + 1
    width = _int_arg(spec, "width", 0)
    return f"{value:0{width}d}" if width > 0 else value


def _int(spec: ValueSpec, st: GenState) -> int:
    low, high = _int_arg(spec, "min", 0), _int_arg(spec, "max", 65535)
    if low > high:
        raise InputError("generator 'int': min is greater than max")
    return st.rng.randint(low, high)


def _hex(spec: ValueSpec, st: GenState) -> str:
    length = _int_arg(spec, "length", 8)
    if length < 1:
        raise InputError("generator 'hex': length must be at least 1")
    number = st.rng.getrandbits(4 * length)
    prefix = str(spec.args.get("prefix", ""))
    if spec.args.get("pad", True) is False:  # `0x1a2c` style: no leading zeros
        return f"{prefix}{number:x}"
    return f"{prefix}{number:0{length}x}"


def _hex_list(spec: ValueSpec, st: GenState) -> str:
    """Random numbers as unpadded `0x` hex in a wrapped list, e.g. a Check Point loguid.

    Args: count (4), bits per number (32), prefix ("0x"), sep (","), wrap ("{}": opening and
    closing text), first_epoch (true: the first number is the event time in seconds).
    """
    count, bits = _int_arg(spec, "count", 4), _int_arg(spec, "bits", 32)
    if count < 1 or bits < 1:
        raise InputError("generator 'hex_list': count and bits must be at least 1")
    prefix, sep = str(spec.args.get("prefix", "0x")), str(spec.args.get("sep", ","))
    wrap = str(spec.args.get("wrap", "{}"))
    numbers = [st.rng.getrandbits(bits) for _ in range(count)]
    if spec.args.get("first_epoch") is True:
        numbers[0] = _micros(st.time) // 1_000_000
    inner = sep.join(f"{prefix}{n:x}" for n in numbers)
    half = len(wrap) // 2
    return wrap[:half] + inner + wrap[half:]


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
    "time.iso_local": _time_iso_local,
    "time.epoch_s": _epoch_s,
    "time.epoch_ms": _epoch_ms,
    "time.epoch_ns": _epoch_ns,
    "uuid": _uuid,
    "counter": _counter,
    "int": _int,
    "hex": _hex,
    "hex_list": _hex_list,
    "ip": _ip,
}
assert set(_FUNCS) == GENERATORS  # every schema generator has an implementation


def generate(spec: ValueSpec, state: GenState) -> Any:
    assert spec.gen is not None
    return _FUNCS[spec.gen](spec, state)
