"""Low-entropy candidate generators for the scan pool ("seedscan").

The scan protocol assigns integer ranges [start, end). For pattern sources
those integers are GENERATOR INDICES, not literal privkeys: index i maps
deterministically to one candidate privkey via candidate(i). The server
stores and credits the same ranges and validates hits identically -- it
never sees the mapping, so no-double-scan and hit validation are unchanged.

Every generator exposes:
    kind      short name (also the default pat-<kind> source suffix)
    space()   total candidate count; MUST equal the server source's
              range size or workers will under/over-cover the space
    candidate(i) -> int privkey in [1, N), or None to skip

Registered sources (see DEFAULT_SOURCES / sources.json):
  pat-mt32     index = 32-bit seed -> std::mt19937(seed) -> 32 bytes.
               Covers the Milk Sad / libbitcoin `bx seed` flaw class:
               wallets whose entropy came from MT19937 seeded with a
               32-bit value (typically time) have only ~4.3G possibilities.
  pat-srand    index = unix timestamp -> srand-style PRNG -> 32 bytes.
               Covers wallets built on srand(time(NULL))+rand() (two
               historical LCG variants x two byte-extraction variants).
  pat-hex      fixed table of patterned 32-byte keys (byte repeats,
               two-byte repeats, famous hex constants).
  pat-pass-*   index -> (wordlist line, mutation) -> SHA256 -> privkey.
               Brainwallet pipeline; space depends on the wordlist so the
               matching source must be registered in sources.json.
"""

import hashlib
import os

from . import crypto

N = crypto.N


def _priv_from_bytes(b: bytes):
    """32 bytes -> privkey int in [1, N). Mod-N bias is ~2^-128, irrelevant."""
    return int.from_bytes(b, "big") % (N - 1) + 1


# ---------------------------------------------------------------- mt19937 --

def _mt_bytes(seed: int) -> bytes:
    """std::mt19937(seed) first 32 output bytes.

    np.random.RandomState(scalar) seeds MT19937 via init_genrand -- bit-for-
    bit identical to C++ std::mt19937(s). rk_fill emits genrand_int32
    outputs little-endian, so bytes(32) = 8 uint32 LE words."""
    import numpy as np
    return np.random.RandomState(seed & 0xFFFFFFFF).bytes(32)


class Mt32Gen:
    """index == 32-bit PRNG seed (Milk Sad class)."""
    kind = "mt32"

    def space(self):
        return 1 << 32

    def candidate(self, i):
        return _priv_from_bytes(_mt_bytes(i))


# ---------------------------------------------------------------- srand ---
# Two historically common LCGs used with srand(time(NULL)):
#   ansi : MSVC/old-MS rand  s = s*214013+2531011, out=(s>>16)&0x7FFF
#   nr   : POSIX-ish LCG    s = s*1103515245+12345,  out=(s>>16)&0x7FFF
# Each timestamp yields VARIANTS extractions so recall isn't tied to one
# byte-packing choice.

_LCGS = {
    "ansi": (214013, 2531011),
    "nr":   (1103515245, 12345),
}

# extraction variant -> function(state_outputs list[int]) -> 32 bytes
# v0: each byte = out & 0xFF           (byte-at-a-time rand()&0xff)
# v1: 8 x uint32 LE from consecutive outputs (out & 0x7FFFFFFF chunks)


def _lcg_stream(seed: int, mul: int, add: int, nout: int):
    s = seed & 0x7FFFFFFF
    out = []
    for _ in range(nout):
        s = (s * mul + add) & 0x7FFFFFFF
        out.append((s >> 16) & 0x7FFF)
    return out


def _extract_bytes(outs):
    return bytes(o & 0xFF for o in outs[:32])


def _extract_words(outs):
    b = bytearray()
    for o in outs:
        b += (o & 0x7FFFFFFF).to_bytes(4, "little")
        if len(b) >= 32:
            return bytes(b[:32])
    return bytes(b[:32]).ljust(32, b"\x00")


_EXTRACTS = (_extract_bytes, _extract_words)


class SrandGen:
    """index -> (timestamp, lcg, extract) -> privkey.

    Space layout: index = ((ts - T0) * NLCG + lcg_idx) * NEXTR + extr_idx
    Default window T0..T1 covers 2009-01-01 .. 2016-01-01 (the height of
    the brainwallet / early-mobile-wallet era)."""
    kind = "srand"
    T0 = 1230768000    # 2009-01-01
    T1 = 1451606400    # 2016-01-01
    NLCG = len(_LCGS)
    NEXTR = len(_EXTRACTS)

    def space(self):
        return (self.T1 - self.T0) * self.NLCG * self.NEXTR

    def candidate(self, i):
        i = int(i)
        extr = i % self.NEXTR
        i //= self.NEXTR
        lcgi = i % self.NLCG
        i //= self.NLCG
        ts = self.T0 + i
        mul, add = list(_LCGS.values())[lcgi]
        outs = _lcg_stream(ts, mul, add, 40)
        return _priv_from_bytes(_EXTRACTS[extr](outs))


# ----------------------------------------------------------------- hexpat --

def _hexpat_table():
    pats = []
    # single-byte repeats: 0x0101.., 0xdead.. style fills
    for b in range(256):
        pats.append(bytes([b]) * 32)
    # two-byte repeats
    for hi in range(256):
        for lo in range(256):
            pats.append(bytes([hi, lo]) * 16)
    # famous 64-bit constants repeated / padded
    consts = [
        "deadbeefcafebabe", "cafebabedeadbeef", "8badf00d8badf00d",
        "feedfacefeedface", "0123456789abcdef", "abcdef0123456789",
        "0011223344556677", "8899aabbccddeeff", "f00dbabef00dbabe",
        "baadf00dbaadf00d", "0badf00d0badf00d", "dec0de00dec0de00",
        "1337133713371337", "c0ffee00c0ffee00", "defec8defec8defe",
        "5eed5eed5eed5eed", "b16b00b516b00b51", "6b6f6f62616e616e",
    ]
    for hx in consts:
        raw = bytes.fromhex(hx)
        pats.append((raw * 4)[:32])
        pats.append(raw.ljust(32, b"\x00"))
        pats.append(raw.rjust(32, b"\x00"))
    # ASCII keys: 32-char strings people actually typed as "keys"
    for s in (b"satoshi", b"bitcoin", b"password", b"12345678",
              b"correct horse battery staple"[:32], b"hello world",
              b"sat0shi", b"to the moon", b"hodl", b"wagmi"):
        pats.append(s.ljust(32, b"\x00")[:32])
        pats.append(hashlib.sha256(s).digest())   # brainwallet of the word
    # dedupe, drop anything mapping to invalid
    seen, out = set(), []
    for p in pats:
        k = _priv_from_bytes(p)
        if k not in seen:
            seen.add(k)
            out.append(k)
    return out


_HEXPAT = None


class HexPatGen:
    kind = "hex"

    def space(self):
        global _HEXPAT
        if _HEXPAT is None:
            _HEXPAT = _hexpat_table()
        return len(_HEXPAT)

    def candidate(self, i):
        global _HEXPAT
        if _HEXPAT is None:
            _HEXPAT = _hexpat_table()
        return _HEXPAT[int(i) % len(_HEXPAT)]


# ------------------------------------------------------------- passphrase --

# Deterministic mutation set applied to every wordlist line. Order is the
# index layout: candidate = SHA256(mutate(word, mut_idx)).
_SUFFIXES = ["", "1", "2", "3", "12", "123", "1234", "!", "!!", "2024",
             "2025", "2026", "0", "01", "007", "69", "420", "666", "777",
             "111", "000", "321", "99", "88", "77", "qwerty"]
_LEET = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5",
                      "t": "7", "A": "4", "E": "3", "I": "1", "O": "0",
                      "S": "5", "T": "7"})


def _mutations(w: str):
    """Yield mutated passphrase candidates for one wordlist line."""
    yield w
    yield w.capitalize()
    yield w.upper()
    yield w.lower()
    yield w.translate(_LEET)
    yield w.capitalize().translate(_LEET)
    for suf in _SUFFIXES[1:]:
        yield w + suf
        yield w.capitalize() + suf
    yield "!" + w
    yield w + "bitcoin"
    yield "bitcoin" + w
    yield w + "BTC"
    yield w[::-1]


_MUT_COUNT = len(list(_mutations("x")))


class PassphraseGen:
    """index -> (word_idx, mutation_idx) -> SHA256(passphrase) -> privkey.

    wordlist: one passphrase per line (rockyou.txt, breach lists, lyrics).
    Lines are used verbatim (stripped); normalization is part of the
    mutation set, not the loader, so word order/format stays stable."""
    kind = "pass"

    def __init__(self, wordlist: str):
        self.path = wordlist
        self._words = None

    def _load(self):
        if self._words is None:
            words = []
            with open(self.path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    s = line.rstrip("\r\n")
                    if s:
                        words.append(s)
            self._words = words
        return self._words

    def space(self):
        return len(self._load()) * _MUT_COUNT

    def candidate(self, i):
        words = self._load()
        wi, mi = divmod(int(i), _MUT_COUNT)
        word = words[wi % len(words)]
        # regenerate the mi-th mutation deterministically
        for j, m in enumerate(_mutations(word)):
            if j == mi % _MUT_COUNT:
                return _priv_from_bytes(hashlib.sha256(
                    m.encode("utf-8")).digest())
        return None


# ------------------------------------------------------------- registry ----

def build_generator(spec: dict):
    """spec = {"kind": ..., ...params} -> generator object."""
    kind = spec["kind"]
    if kind == "mt32":
        return Mt32Gen()
    if kind == "srand":
        g = SrandGen()
        if "t0" in spec:
            g.T0 = int(spec["t0"])
        if "t1" in spec:
            g.T1 = int(spec["t1"])
        return g
    if kind == "hex":
        return HexPatGen()
    if kind == "pass":
        return PassphraseGen(spec["wordlist"])
    raise ValueError(f"unknown pattern kind {kind!r}")


# Default pattern -> source-name suffix used in sources.json / --source.
DEFAULT_PATTERN_KINDS = ("mt32", "srand", "hex")
