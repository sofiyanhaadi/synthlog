"""Value generators named in profiles (`gen:`). All randomness comes from the given rng."""

from __future__ import annotations

import ipaddress
import random
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from operator import attrgetter
from typing import Any

from synthlog.errors import InputError
from synthlog.profiles.schema import GENERATORS, ValueSpec

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_US = timedelta(microseconds=1)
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
    # per-event memos for the compiled generators; the owner clears them when `time` changes
    local_time: datetime | None = None
    utc_time: datetime | None = None
    micros: int | None = None


def tz_from_offset(offset: str) -> tzinfo:
    """tzinfo for an offset such as `+0700` or `-05:30`."""
    match = _OFFSET_RE.match(offset)
    if not match:
        raise InputError(f"invalid timezone offset '{offset}'; expected like +0700")
    delta = timedelta(hours=int(match[2]), minutes=int(match[3]))
    return timezone(-delta if match[1] == "-" else delta)


def _micros(t: datetime) -> int:
    return (t - _EPOCH) // _US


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


_FMT_MS_RE = re.compile(r"%([%L])")


def _strftime(moment: datetime, fmt: str) -> str:
    """`strftime` plus `%L` for milliseconds (three digits); `%%` stays a literal percent."""
    if "%L" in fmt:
        fmt = _FMT_MS_RE.sub(
            lambda m: "%%" if m[1] == "%" else f"{moment.microsecond // 1000:03d}", fmt
        )
    return moment.strftime(fmt)


def _time_local(spec: ValueSpec, st: GenState) -> str:
    return _strftime(_shifted(spec, st).astimezone(st.local_tz), _fmt(spec))


def _time_utc(spec: ValueSpec, st: GenState) -> str:
    return _strftime(_shifted(spec, st).astimezone(UTC), _fmt(spec))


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


# --- compiled generators ---------------------------------------------------------------------
# `compile_generator` resolves a spec's arguments once and returns a function of the state alone.
# Each one draws from the rng exactly as the matching function above does (same calls, same
# order, same bounds), so output is identical. A spec the fast path cannot take, or one whose
# arguments are invalid, gets None: the caller then uses `generate`, which raises as before.

_FAST_DIRECTIVES = {"Y": "%04d", "m": "%02d", "d": "%02d", "H": "%02d", "M": "%02d", "S": "%02d"}
_FAST_ATTRS = {"Y": "year", "m": "month", "d": "day", "H": "hour", "M": "minute", "S": "second"}


def _fast_formatter(fmt: str) -> Callable[[datetime], str] | None:
    """A faster equal of `strftime(fmt)` for plain numeric directives (4-digit years only)."""
    parts: list[str] = []
    attrs: list[str] = []
    i = 0
    while i < len(fmt):
        char = fmt[i]
        if char == "%":
            directive = fmt[i + 1 : i + 2]
            if directive not in _FAST_DIRECTIVES:
                return None
            parts.append(_FAST_DIRECTIVES[directive])
            attrs.append(_FAST_ATTRS[directive])
            i += 2
        elif ord(char) < 128 and char.isprintable():
            parts.append(char)
            i += 1
        else:
            return None
    if not attrs:
        return None
    template = "".join(parts)
    getter = attrgetter(*attrs)
    needs_year = "year" in attrs

    def fast(moment: datetime) -> str:
        if needs_year and not 1000 <= moment.year <= 9999:
            return moment.strftime(fmt)
        values = getter(moment)
        return template % (values if len(attrs) > 1 else (values,))

    return fast


def _formatter(fmt: str) -> Callable[[datetime], str]:
    if "%L" in fmt:
        return lambda moment: _strftime(moment, fmt)
    return _fast_formatter(fmt) or (lambda moment: moment.strftime(fmt))


def _make_time(spec: ValueSpec, kind: str) -> Callable[[GenState], Any]:
    offset, jitter = _int_arg(spec, "offset_s", 0), _int_arg(spec, "jitter_s", 0)
    fmt = _fmt(spec)
    render = _formatter(fmt) if kind in ("time.utc", "time.local") else None
    if jitter > 0:
        base, bits = float(offset), jitter.bit_length()

        def shifted(st: GenState) -> datetime:
            getrandbits = st.rng.getrandbits
            r = getrandbits(bits)
            while r >= jitter:
                r = getrandbits(bits)
            return st.time + timedelta(seconds=base + r)

    elif offset:
        delta = timedelta(seconds=float(offset))

        def shifted(st: GenState) -> datetime:
            return st.time + delta

    else:
        shifted = None  # type: ignore[assignment]

    def to_local(st: GenState) -> datetime:
        if shifted is not None:
            return shifted(st).astimezone(st.local_tz)
        moment = st.local_time
        if moment is None:
            moment = st.local_time = st.time.astimezone(st.local_tz)
        return moment

    def to_utc(st: GenState) -> datetime:
        if shifted is not None:
            return shifted(st).astimezone(UTC)
        moment = st.utc_time
        if moment is None:
            moment = st.utc_time = st.time.astimezone(UTC)
        return moment

    if kind == "time.local":
        assert render is not None
        return lambda st: render(to_local(st))
    if kind == "time.utc":
        assert render is not None
        return lambda st: render(to_utc(st))
    if kind == "time.iso":

        def iso(st: GenState) -> str:
            t = to_utc(st)
            return f"{t:%Y-%m-%dT%H:%M:%S}.{t.microsecond // 1000:03d}Z"

        return iso

    def iso_local(st: GenState) -> str:
        t = to_local(st)
        offset_text = t.strftime("%z")
        return (
            f"{t:%Y-%m-%dT%H:%M:%S}.{t.microsecond // 1000:03d}{offset_text[:3]}:{offset_text[3:]}"
        )

    return iso_local


def _event_micros(st: GenState) -> int:
    value = st.micros
    if value is None:
        value = st.micros = (st.time - _EPOCH) // _US
    return value


def _make_int(spec: ValueSpec) -> Callable[[GenState], Any]:
    low, high = _int_arg(spec, "min", 0), _int_arg(spec, "max", 65535)
    if low > high:
        raise InputError("generator 'int': min is greater than max")
    width = high - low + 1
    bits = width.bit_length()

    def draw(st: GenState) -> int:
        getrandbits = st.rng.getrandbits
        r = getrandbits(bits)
        while r >= width:
            r = getrandbits(bits)
        return low + r

    return draw


def _make_ip(spec: ValueSpec) -> Callable[[GenState], Any]:
    cidr = str(spec.args.get("cidr", "192.0.2.0/24"))
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise InputError(f"generator 'ip': invalid cidr '{cidr}'") from exc
    size = net.num_addresses
    low, high = (1, size - 1) if size > 2 else (0, size)
    width = high - low
    if width < 1:
        raise InputError("empty range")
    bits = width.bit_length()
    first = int(net.network_address) + low
    v4 = net.version == 4

    def draw(st: GenState) -> str:
        getrandbits = st.rng.getrandbits
        r = getrandbits(bits)
        while r >= width:
            r = getrandbits(bits)
        n = first + r
        if v4:
            return f"{n >> 24}.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}"
        return str(net.network_address + (low + r))

    return draw


def _make_hex(spec: ValueSpec) -> Callable[[GenState], Any]:
    length = _int_arg(spec, "length", 8)
    if length < 1:
        raise InputError("generator 'hex': length must be at least 1")
    bits = 4 * length
    prefix = str(spec.args.get("prefix", ""))
    pattern = "x" if spec.args.get("pad", True) is False else f"0{length}x"
    return lambda st: f"{prefix}{st.rng.getrandbits(bits):{pattern}}"


def _make_counter(spec: ValueSpec) -> Callable[[GenState], Any]:
    start, width = _int_arg(spec, "start", 1), _int_arg(spec, "width", 0)
    pattern = f"0{width}d"

    def count(st: GenState) -> int | str:
        key = (st.device_id, st.field)
        value = st.counters.get(key, start)
        st.counters[key] = value + 1
        return f"{value:{pattern}}" if width > 0 else value

    return count


def _make_uuid(spec: ValueSpec) -> Callable[[GenState], Any]:
    return lambda st: str(uuid.UUID(int=st.rng.getrandbits(128), version=4))


def _make_epoch_ns(spec: ValueSpec) -> Callable[[GenState], Any]:
    def epoch_ns(st: GenState) -> int:
        getrandbits = st.rng.getrandbits
        r = getrandbits(10)  # randrange(1000)
        while r >= 1000:
            r = getrandbits(10)
        return _event_micros(st) * 1000 + r

    return epoch_ns


_MAKERS: dict[str, Callable[[ValueSpec], Callable[[GenState], Any]]] = {
    "time.local": lambda spec: _make_time(spec, "time.local"),
    "time.utc": lambda spec: _make_time(spec, "time.utc"),
    "time.iso": lambda spec: _make_time(spec, "time.iso"),
    "time.iso_local": lambda spec: _make_time(spec, "time.iso_local"),
    "time.epoch_s": lambda spec: lambda st: _event_micros(st) // 1_000_000,
    "time.epoch_ms": lambda spec: lambda st: _event_micros(st) // 1000,
    "time.epoch_ns": _make_epoch_ns,
    "uuid": _make_uuid,
    "counter": _make_counter,
    "int": _make_int,
    "hex": _make_hex,
    "ip": _make_ip,
}


def compile_generator(spec: ValueSpec) -> Callable[[GenState], Any] | None:
    """A function of the state alone for `spec.gen`, or None to use `generate` instead."""
    maker = _MAKERS.get(spec.gen or "")
    if maker is None:
        return None
    try:
        return maker(spec)
    except InputError:
        return None  # `generate` raises it again, at the same point as before
