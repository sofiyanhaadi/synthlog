"""AES-256-CBC with PKCS#7 padding (FIPS 197, SP 800-38A), in plain Python.

Only for the Wazuh agent protocol (`wazuh_protocol`), whose messages must be encrypted this way
to be read at all. It saves every other user a compiled dependency. It is not constant-time and
is not meant to protect secrets: do not use it for anything else.
"""

from __future__ import annotations

import struct

BLOCK = 16
_ROUNDS = 14  # AES-256


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _mul(a: int, b: int) -> int:
    """Product in GF(2^8)."""
    out = 0
    while b:
        if b & 1:
            out ^= a
        a, b = _xtime(a), b >> 1
    return out


def _build_sbox() -> list[int]:
    """The S-box from its definition: the inverse in GF(2^8), then the affine transform."""
    exp, log = [0] * 255, [0] * 256
    value = 1
    for i in range(255):
        exp[i], log[value] = value, i
        value ^= _xtime(value)  # times the generator 3
    box = []
    for a in range(256):
        b = exp[(255 - log[a]) % 255] if a else 0
        out = 0x63
        for shift in range(5):
            out ^= ((b << shift) | (b >> (8 - shift))) & 0xFF
        box.append(out)
    return box


def _rotr8(word: int) -> int:
    return (word >> 8) | ((word & 0xFF) << 24)


def _tables(box: list[int], column: tuple[int, int, int, int]) -> list[list[int]]:
    """Four tables that do the substitution and the column mix of one byte position each."""
    c0, c1, c2, c3 = column
    first = [
        (_mul(s, c0) << 24) | (_mul(s, c1) << 16) | (_mul(s, c2) << 8) | _mul(s, c3) for s in box
    ]
    out = [first]
    for _ in range(3):
        out.append([_rotr8(word) for word in out[-1]])
    return out


_SBOX = _build_sbox()
_INV_SBOX = [0] * 256
for _i, _s in enumerate(_SBOX):
    _INV_SBOX[_s] = _i
_ENC = _tables(_SBOX, (2, 1, 1, 3))
_DEC = _tables(_INV_SBOX, (14, 9, 13, 11))
_MIX_ONLY = _tables(list(range(256)), (14, 9, 13, 11))  # InvMixColumns, for the key schedule


def _sub_word(word: int) -> int:
    s = _SBOX
    return (
        (s[word >> 24] << 24)
        | (s[(word >> 16) & 0xFF] << 16)
        | (s[(word >> 8) & 0xFF] << 8)
        | s[word & 0xFF]
    )


class Aes256Cbc:
    """One key and IV; every call starts again from the IV."""

    def __init__(self, key: bytes, iv: bytes) -> None:
        if len(key) != 32 or len(iv) != BLOCK:
            raise ValueError("AES-256-CBC needs a 32-byte key and a 16-byte IV")
        words = list(struct.unpack(">8I", key))
        rcon = 1
        for i in range(8, 4 * (_ROUNDS + 1)):
            word = words[-1]
            if i % 8 == 0:
                word = _sub_word(((word << 8) | (word >> 24)) & 0xFFFFFFFF) ^ (rcon << 24)
                rcon = _xtime(rcon)
            elif i % 8 == 4:
                word = _sub_word(word)
            words.append(words[i - 8] ^ word)
        self._enc = [tuple(words[i : i + 4]) for i in range(0, len(words), 4)]
        m0, m1, m2, m3 = _MIX_ONLY
        self._dec = [
            keys
            if i in (0, _ROUNDS)
            else tuple(
                m0[w >> 24] ^ m1[(w >> 16) & 0xFF] ^ m2[(w >> 8) & 0xFF] ^ m3[w & 0xFF]
                for w in keys
            )
            for i, keys in enumerate(reversed(self._enc))
        ]
        self._iv = struct.unpack(">4I", iv)

    def encrypt(self, data: bytes) -> bytes:
        fill = BLOCK - len(data) % BLOCK
        data += bytes([fill]) * fill
        t0, t1, t2, t3 = _ENC
        s = _SBOX
        first, middle, last = self._enc[0], self._enc[1:-1], self._enc[-1]
        a, b, c, d = self._iv
        out = []
        for w0, w1, w2, w3 in struct.iter_unpack(">4I", data):
            a ^= w0 ^ first[0]
            b ^= w1 ^ first[1]
            c ^= w2 ^ first[2]
            d ^= w3 ^ first[3]
            for k0, k1, k2, k3 in middle:
                a, b, c, d = (
                    t0[a >> 24] ^ t1[(b >> 16) & 0xFF] ^ t2[(c >> 8) & 0xFF] ^ t3[d & 0xFF] ^ k0,
                    t0[b >> 24] ^ t1[(c >> 16) & 0xFF] ^ t2[(d >> 8) & 0xFF] ^ t3[a & 0xFF] ^ k1,
                    t0[c >> 24] ^ t1[(d >> 16) & 0xFF] ^ t2[(a >> 8) & 0xFF] ^ t3[b & 0xFF] ^ k2,
                    t0[d >> 24] ^ t1[(a >> 16) & 0xFF] ^ t2[(b >> 8) & 0xFF] ^ t3[c & 0xFF] ^ k3,
                )
            a, b, c, d = (
                _final(s, a, b, c, d) ^ last[0],
                _final(s, b, c, d, a) ^ last[1],
                _final(s, c, d, a, b) ^ last[2],
                _final(s, d, a, b, c) ^ last[3],
            )
            out.append(struct.pack(">4I", a, b, c, d))
        return b"".join(out)

    def decrypt(self, data: bytes) -> bytes:
        """Raises ValueError when the length or the padding is wrong (usually: a wrong key)."""
        if not data or len(data) % BLOCK:
            raise ValueError("ciphertext length is not a multiple of 16")
        t0, t1, t2, t3 = _DEC
        s = _INV_SBOX
        first, middle, last = self._dec[0], self._dec[1:-1], self._dec[-1]
        previous = self._iv
        out = []
        for block in struct.iter_unpack(">4I", data):
            a, b, c, d = (w ^ k for w, k in zip(block, first, strict=True))
            for k0, k1, k2, k3 in middle:
                a, b, c, d = (
                    t0[a >> 24] ^ t1[(d >> 16) & 0xFF] ^ t2[(c >> 8) & 0xFF] ^ t3[b & 0xFF] ^ k0,
                    t0[b >> 24] ^ t1[(a >> 16) & 0xFF] ^ t2[(d >> 8) & 0xFF] ^ t3[c & 0xFF] ^ k1,
                    t0[c >> 24] ^ t1[(b >> 16) & 0xFF] ^ t2[(a >> 8) & 0xFF] ^ t3[d & 0xFF] ^ k2,
                    t0[d >> 24] ^ t1[(c >> 16) & 0xFF] ^ t2[(b >> 8) & 0xFF] ^ t3[a & 0xFF] ^ k3,
                )
            out.append(
                struct.pack(
                    ">4I",
                    _final(s, a, d, c, b) ^ last[0] ^ previous[0],
                    _final(s, b, a, d, c) ^ last[1] ^ previous[1],
                    _final(s, c, b, a, d) ^ last[2] ^ previous[2],
                    _final(s, d, c, b, a) ^ last[3] ^ previous[3],
                )
            )
            previous = block
        plain = b"".join(out)
        fill = plain[-1]
        if not 1 <= fill <= BLOCK or plain[-fill:] != bytes([fill]) * fill:
            raise ValueError("bad padding")
        return plain[:-fill]


def _final(box: list[int], a: int, b: int, c: int, d: int) -> int:
    """The last round has no column mix: one byte from each of four words."""
    return (
        (box[a >> 24] << 24)
        | (box[(b >> 16) & 0xFF] << 16)
        | (box[(c >> 8) & 0xFF] << 8)
        | box[d & 0xFF]
    )
