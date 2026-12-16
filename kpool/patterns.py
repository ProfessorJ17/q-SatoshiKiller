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

# ------------------------------------------------------- mt extraction -----
# bx seed / Trust Wallet consumed MT19937 output differently across
# implementations. These variants cover the plausible packings; each is a
# separate slice of the same 2^32 seed space.

def _mt_variant_bytes(seed: int, nbytes: int, variant: int) -> bytes:
    import numpy as np
    rs = np.random.RandomState(seed & 0xFFFFFFFF)
    if variant == 0:
        return rs.bytes(nbytes)                    # raw LE-word stream
    if variant == 1:
        return rs.bytes(nbytes)[::-1]              # reversed
    if variant == 2:
        return rs.bytes(nbytes * 2)[nbytes:]       # skip first block
    if variant == 3:                                # byte-swap each word
        b = rs.bytes(nbytes)
        return b"".join(b[i:i + 4][::-1]
                        for i in range(0, nbytes, 4))
    if variant == 4:
        return rs.bytes(nbytes * 3)[2 * nbytes:]   # skip two blocks
    raise ValueError(variant)


MT_VARIANTS = 5


def _mt_bytes(seed: int) -> bytes:
    """std::mt19937(seed) first 32 output bytes (variant 0, kept for tests)."""
    return _mt_variant_bytes(seed, 32, 0)


class Mt32Gen:
    """index -> (32-bit seed, extraction variant) -> privkey.

    Covers the Milk Sad / libbitcoin `bx seed` flaw class: wallets whose
    entropy came from MT19937 seeded with a 32-bit value. Space =
    2^32 seeds x MT_VARIANTS output packings."""
    kind = "mt32"

    def space(self):
        return (1 << 32) * MT_VARIANTS

    def candidate(self, i):
        i = int(i)
        v = i % MT_VARIANTS
        seed = i // MT_VARIANTS
        return _priv_from_bytes(_mt_variant_bytes(seed, 32, v))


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
    T1 = 1767225600    # 2026-01-01 (extended: legacy scripts/bots kept
                       # using srand(time) well past 2016)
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
        self._loaded = False

    def _load(self):
        """Memory-lean load: keep the raw file bytes + start/end offsets
        for non-empty lines only (~350MB for rockyou vs ~2GB as str list).
        Spawned worker processes each pay this once."""
        if self._loaded:
            return
        from array import array
        with open(self.path, "rb") as f:
            data = f.read()
        starts, ends = array("q"), array("q")
        pos, n = 0, len(data)
        while pos < n:
            j = data.find(b"\n", pos)
            if j < 0:
                j = n
            if data[pos:j].rstrip(b"\r"):
                starts.append(pos)
                ends.append(j)
            pos = j + 1
        self._data = data
        self._starts = starts
        self._ends = ends
        self._loaded = True

    def space(self):
        self._load()
        return len(self._starts) * _MUT_COUNT

    def candidate(self, i):
        self._load()
        wi, mi = divmod(int(i), _MUT_COUNT)
        wi %= len(self._starts)
        word = self._data[self._starts[wi]:self._ends[wi]] \
            .rstrip(b"\r").decode("utf-8", errors="replace")
        # regenerate the mi-th mutation deterministically
        for j, m in enumerate(_mutations(word)):
            if j == mi % _MUT_COUNT:
                return _priv_from_bytes(hashlib.sha256(
                    m.encode("utf-8")).digest())
        return None


# ------------------------------------------------------------- bip39-mt ----

class Bip39MtGen:
    """Trust Wallet / CVE-2023-31290 class: 32-bit MT19937 seed ->
    128-bit entropy -> 12-word BIP39 mnemonic -> BIP32 path -> privkey.

    index -> (seed, extraction variant, derivation path). Two paths seen
    on-chain for BTC: m/44'/0'/0'/0/0 (legacy P2PKH) and m/84'/0'/0'/0/0
    (native segwit -- same compressed-pubkey hash160 our watchlist
    matches). Space = 2^32 x MT_VARIANTS x 2 paths."""
    kind = "bip39mt"
    ENT = 16                      # 128-bit entropy -> 12 words
    PATHS = ("m/44'/0'/0'/0/0", "m/49'/0'/0'/0/0",
             "m/84'/0'/0'/0/0", "m/86'/0'/0'/0/0")

    def space(self):
        return (1 << 32) * MT_VARIANTS * len(self.PATHS)

    def candidate(self, i):
        from .bip39 import (derive_path, mnemonic_from_entropy,
                            seed_from_mnemonic)
        i = int(i)
        per_seed = MT_VARIANTS * len(self.PATHS)
        rem = i % per_seed
        v = rem % MT_VARIANTS
        pi = rem // MT_VARIANTS
        seed = i // per_seed
        ent = _mt_variant_bytes(seed, self.ENT, v)
        mn = mnemonic_from_entropy(ent)
        return derive_path(seed_from_mnemonic(mn), self.PATHS[pi])


# ------------------------------------------------------------- lcg seeds ---
# pat-srand only seeds LCGs with timestamps. Real wallets/scripts also used
# LCGs seeded with arbitrary 32-bit values (user-chosen seeds, PID+time
# mixes, small integers). This covers the full 2^32 seed space for the
# four most common LCG constants, with the same two byte-extractions.

_LCGS32 = {
    # name:     (mul, add, state_bits, out_kind)
    "ansi":    (214013, 2531011, 32, "hi15"),   # MSVC / old-MS rand()
    "nr":      (1103515245, 12345, 31, "hi15"), # POSIX / glibc TYPE_0
    "randu":   (65539, 0, 31, "state"),        # RANDU mod 2^31
    "borland": (22695477, 1, 32, "hi15"),       # Borland C/C++ rand()
}


def _lcg32_stream(seed: int, mul: int, add: int, bits: int,
                  out_kind: str, nout: int):
    s = seed & ((1 << bits) - 1)
    mask = (1 << bits) - 1
    out = []
    for _ in range(nout):
        s = (s * mul + add) & mask
        out.append((s >> 16) & 0x7FFF if out_kind == "hi15"
                   else s & 0x7FFFFFFF)
    return out


class Lcg32Gen:
    """index -> (32-bit seed, lcg, extract) -> privkey.

    Space = 2^32 seeds x len(_LCGS32) x len(_EXTRACTS)."""
    kind = "lcg"

    def space(self):
        return (1 << 32) * len(_LCGS32) * len(_EXTRACTS)

    def candidate(self, i):
        i = int(i)
        extr = i % len(_EXTRACTS)
        i //= len(_EXTRACTS)
        lgi = i % len(_LCGS32)
        seed = i // len(_LCGS32)
        mul, add, bits, outk = list(_LCGS32.values())[lgi]
        outs = _lcg32_stream(seed, mul, add, bits, outk, 40)
        return _priv_from_bytes(_EXTRACTS[extr](outs))


# ------------------------------------------------------------- xorshift ---
# Non-cryptographic XORshift generators used in games/simulations/tools.
# Two common variants, each fed a 32-bit seed; packing variants cover the
# plausible byte orders.

_XS64_MASK = (1 << 64) - 1


def _xs32_stream(seed: int, nout: int):
    x = seed & 0xFFFFFFFF or 0x9E3779B9   # seed 0 is degenerate
    out = []
    for _ in range(nout):
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        out.append(x & 0xFFFFFFFF)
    return out


def _xs64_stream(seed: int, nout: int):
    # xorshift64* seeded via splitmix-style expansion of the 32-bit index
    x = ((seed * 0x9E3779B97F4A7C15) + 0xD1B54A32D192ED03) & _XS64_MASK or 1
    out = []
    for _ in range(nout):
        x ^= x >> 12
        x ^= (x << 25) & _XS64_MASK
        x ^= x >> 27
        x &= _XS64_MASK
        out.append(((x * 0x2545F4914F6CDD1D) & _XS64_MASK) >> 32)
    return out


def _pack_words(outs, nbytes: int, variant: int) -> bytes:
    """Pack generator outputs into nbytes.
    v0: 8 x uint32 LE | v1: 8 x uint32 BE
    v2: low byte of each of 32 outputs | v3: high byte likewise."""
    if variant < 2:
        e = "little" if variant == 0 else "big"
        b = b"".join((o & 0xFFFFFFFF).to_bytes(4, e) for o in outs[:8])
        return b[:nbytes].ljust(nbytes, b"\x00")
    shift = 0 if variant == 2 else 24
    return bytes(((o >> shift) & 0xFF) for o in outs[:nbytes])


class XorShiftGen:
    """index -> (32-bit seed, algo, packing) -> privkey.

    Space = 2^32 seeds x 2 algos x 4 packings."""
    kind = "xorshift"
    ALGOS = ("xs32", "xs64")
    PACKS = 4

    def space(self):
        return (1 << 32) * len(self.ALGOS) * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        i //= self.PACKS
        ai = i % len(self.ALGOS)
        seed = i // len(self.ALGOS)
        outs = (_xs32_stream if self.ALGOS[ai] == "xs32"
                else _xs64_stream)(seed, 32)
        return _priv_from_bytes(_pack_words(outs, 32, pack))


# ----------------------------------------------------------------- java ---
# java.util.Random: 48-bit LCG scrambled from the seed. Weak-Android-wallet
# class -- old bitcoin wallets seeded it with time or small values. We
# cover all 32-bit seed arguments (time fits) x two output packings.

_JAVA_MULT = 0x5DEECE66D
_JAVA_ADD = 0xB
_JAVA_MASK = (1 << 48) - 1


def _java_stream(seed32: int, nout: int):
    s = (seed32 ^ _JAVA_MULT) & _JAVA_MASK
    out = []
    for _ in range(nout):
        s = (s * _JAVA_MULT + _JAVA_ADD) & _JAVA_MASK
        out.append(s >> 16)          # next(32)
    return out


class JavaGen:
    """index -> (32-bit seed arg, packing) -> privkey.

    Space = 2^32 seeds x 2 packings."""
    kind = "java"
    PACKS = 2

    def space(self):
        return (1 << 32) * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        seed = i // self.PACKS
        outs = _java_stream(seed, 8)
        if pack == 0:
            # OpenJDK nextBytes(): little-endian bytes of each nextInt
            b = bytearray()
            for o in outs:
                b += (o & 0xFFFFFFFF).to_bytes(4, "little")
        else:
            b = b"".join((o & 0xFFFFFFFF).to_bytes(4, "big")
                         for o in outs)
        return _priv_from_bytes(bytes(b[:32]))


# ---------------------------------------------------------------- glibc ---
# glibc random()/rand() = additive lagged-Fibonacci TYPE_3 (deg 31, sep 3),
# NOT the ANSI LCG pat-srand approximates. Seeded by srandom(seed); the
# classic case is time(NULL). Window-based like SrandGen.

_GLIBC_DEG = 31
_GLIBC_SEP = 3
_GLIBC_DISCARD = 310          # 10 * degree, per BSD/glibc init


def _glibc_stream(seed: int, nout: int):
    r = [0] * _GLIBC_DEG
    r[0] = seed if seed else 1
    for i in range(1, _GLIBC_DEG):
        # Park-Miller init step, mod 2^31-1 (glibc good_rand equivalent)
        r[i] = (16807 * r[i - 1]) % 2147483647
    f, p = _GLIBC_SEP, 0
    out = []
    for _ in range(_GLIBC_DISCARD + nout):
        r[f] = (r[f] + r[p]) & 0xFFFFFFFF
        v = (r[f] >> 1) & 0x7FFFFFFF
        f += 1
        if f >= _GLIBC_DEG:
            f = 0
        p += 1
        if p >= _GLIBC_DEG:
            p = 0
        out.append(v)
    return out[-nout:]


class GlibcGen:
    """index -> (timestamp, extract) -> privkey.

    Space = (T1-T0) timestamps x len(_EXTRACTS). Default window matches
    SrandGen: 2009-01-01 .. 2026-01-01."""
    kind = "glibc"
    T0 = 1230768000
    T1 = 1767225600
    NEXTR = len(_EXTRACTS)

    def space(self):
        return (self.T1 - self.T0) * self.NEXTR

    def candidate(self, i):
        i = int(i)
        extr = i % self.NEXTR
        ts = self.T0 + i // self.NEXTR
        outs = _glibc_stream(ts & 0xFFFFFFFF, 40)
        return _priv_from_bytes(_EXTRACTS[extr](outs))


# ---------------------------------------------------------- bip39-weak ----
# "Badly rolled" BIP39: entropy with obvious patterns (byte repeats,
# sequential runs, famous constants, ASCII padding) -> real mnemonic ->
# BIP32. Tiny space, near-zero cost, covers the manual/dice-bias class.

def _weak_entropies():
    pats = []
    for b in range(256):
        pats.append(bytes([b]) * 16)
    for hi in range(256):
        for lo in range(256):
            pats.append(bytes([hi, lo]) * 8)
    pats += [
        bytes(range(16)), bytes(range(15, -1, -1)),
        bytes(range(0xF0, 0xE0, -1)), bytes([0xAA]) * 8 + bytes([0x55]) * 8,
        bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        bytes.fromhex("fedcba9876543210fedcba9876543210")[:16],
        bytes.fromhex("0123456789abcdeffedcba9876543210")[:16],
        bytes.fromhex("deadbeefcafebabef00dd00d12345678")[:16],
        bytes.fromhex("00112233445566778899aabbccddeeff")[:16],
        bytes.fromhex("8badf00d8badf00d1337133713371337")[:16],
    ]
    for s in (b"satoshi", b"bitcoin", b"password", b"correct horse",
              b"hello world", b"0123456789abcdef", b"fedcba9876543210",
              b"privatekey", b"secret", b"to the moon"):
        pats.append(s.ljust(16, b"\x00")[:16])
        pats.append(s.rjust(16, b"\x00")[:16])
    seen, out = set(), []
    for p in pats:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


_WEAK_ENT = None


class Bip39WeakGen:
    """index -> (entropy pattern, derivation path) -> privkey.

    Space = len(patterned entropies) x len(PATHS)."""
    kind = "bip39weak"
    PATHS = ("m/84'/0'/0'/0/0", "m/49'/0'/0'/0/0",
             "m/44'/0'/0'/0/0", "m/86'/0'/0'/0/0")

    def space(self):
        global _WEAK_ENT
        if _WEAK_ENT is None:
            _WEAK_ENT = _weak_entropies()
        return len(_WEAK_ENT) * len(self.PATHS)

    def candidate(self, i):
        from .bip39 import (derive_path, mnemonic_from_entropy,
                            seed_from_mnemonic)
        global _WEAK_ENT
        if _WEAK_ENT is None:
            _WEAK_ENT = _weak_entropies()
        i = int(i)
        pi = i % len(self.PATHS)
        ent = _WEAK_ENT[(i // len(self.PATHS)) % len(_WEAK_ENT)]
        mn = mnemonic_from_entropy(ent)
        return derive_path(seed_from_mnemonic(mn), self.PATHS[pi])


# ----------------------------------------------------------------- mwc ----
# MWC1616 -- the PRNG behind old V8 Math.random() (pre-2015). Two 16-bit
# LCG states combined into 32-bit outputs; brainwallet scripts and early
# web wallets used it for "random" keys. Seed model: 32-bit index split
# across the two state words (mix variant covers alternate splittings).

def _mwc_stream(seed: int, mix: int, nout: int):
    x = seed & 0xFFFF or 1
    if mix == 0:
        y = (seed >> 16) & 0xFFFF or 2
    else:
        y = ((seed * 0x9E3779B9) >> 16) & 0xFFFF or 3
    out = []
    for _ in range(nout):
        x = (18030 * (x & 0xFFFF) + (x >> 16)) & 0xFFFFFFFF
        y = (36969 * (y & 0xFFFF) + (y >> 16)) & 0xFFFFFFFF
        out.append(((x & 0xFFFF) << 16) | (y & 0xFFFF))
    return out


class MwcGen:
    """index -> (32-bit seed, state-mix, packing) -> privkey.

    Space = 2^32 seeds x 2 mixes x 2 packings."""
    kind = "mwc"
    MIXES = 2
    PACKS = 2

    def space(self):
        return (1 << 32) * self.MIXES * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        i //= self.PACKS
        mix = i % self.MIXES
        seed = i // self.MIXES
        outs = _mwc_stream(seed, mix, 8)
        e = "little" if pack == 0 else "big"
        b = b"".join((o & 0xFFFFFFFF).to_bytes(4, e) for o in outs)
        return _priv_from_bytes(b)


# ---------------------------------------------------------------- pad32 ---
# "Casting a smaller int into a 256-bit slot": 32-bit values repeated,
# shifted, or zero-padded into key-sized patterns. Complements pat-hex
# (which covers literal byte repeats) by iterating the VALUE space.

_PAD_LAYOUTS = 8


def _pad32_bytes(i32: int, layout: int) -> bytes:
    v = i32 & 0xFFFFFFFF
    be = v.to_bytes(4, "big")
    le = v.to_bytes(4, "little")
    if layout == 0:
        return be * 8
    if layout == 1:
        return le * 8
    if layout == 2:
        return be + b"\x00" * 28
    if layout == 3:
        return b"\x00" * 28 + be
    if layout == 4:
        return le + b"\x00" * 28
    if layout == 5:
        return b"\x00" * 28 + le
    if layout == 6:
        return bytes([v & 0xFF]) * 32
    return bytes([(v >> 24) & 0xFF]) * 32


class Pad32Gen:
    """index -> (32-bit value, layout) -> privkey.

    Space = 2^32 values x _PAD_LAYOUTS."""
    kind = "pad32"

    def space(self):
        return (1 << 32) * _PAD_LAYOUTS

    def candidate(self, i):
        i = int(i)
        lay = i % _PAD_LAYOUTS
        v = i // _PAD_LAYOUTS
        return _priv_from_bytes(_pad32_bytes(v, lay))


# ---------------------------------------------------------- bip39-seq ----
# Structured BIP39 entropy: arithmetic byte sequences and nibble patterns
# -- what "rolling dice wrong" / sequential-entropy tools produce.

def _seq_entropies():
    ents = []
    for s in range(256):
        for d in (1, 3, 5, 7, 15, 16, 17, 31, 32, 63):
            ents.append(bytes(((s + d * j) & 0xFF) for j in range(16)))
    for hi in range(16):
        for lo in range(16):
            ents.append(bytes([(hi << 4) | lo] * 16))
    seen, out = set(), []
    for e in ents:
        if e not in seen:
            seen.add(e)
            out.append(e)
    return out


_SEQ_ENT = None


class Bip39SeqGen:
    """index -> (entropy pattern, path) -> privkey. Tiny space."""
    kind = "bip39seq"
    PATHS = ("m/84'/0'/0'/0/0", "m/49'/0'/0'/0/0",
             "m/44'/0'/0'/0/0", "m/86'/0'/0'/0/0")

    def space(self):
        global _SEQ_ENT
        if _SEQ_ENT is None:
            _SEQ_ENT = _seq_entropies()
        return len(_SEQ_ENT) * len(self.PATHS)

    def candidate(self, i):
        from .bip39 import (derive_path, mnemonic_from_entropy,
                            seed_from_mnemonic)
        global _SEQ_ENT
        if _SEQ_ENT is None:
            _SEQ_ENT = _seq_entropies()
        i = int(i)
        pi = i % len(self.PATHS)
        ent = _SEQ_ENT[(i // len(self.PATHS)) % len(_SEQ_ENT)]
        mn = mnemonic_from_entropy(ent)
        return derive_path(seed_from_mnemonic(mn), self.PATHS[pi])


# ------------------------------------------------------------ bip39-pass --
# Weak BIP39 PASSPHRASES (the 25th word): fixed well-known mnemonics x
# wordlist passphrase x BIP32 path. The classic brainwallet-via-BIP39
# mistake: strong mnemonic + "password"-grade passphrase.

def _load_wordlist(path: str):
    """-> (data, starts, ends): memory-lean line index shared by the
    wordlist-backed generators (same layout as PassphraseGen._load)."""
    from array import array
    with open(path, "rb") as f:
        data = f.read()
    starts, ends = array("q"), array("q")
    pos, n = 0, len(data)
    while pos < n:
        j = data.find(b"\n", pos)
        if j < 0:
            j = n
        if data[pos:j].rstrip(b"\r"):
            starts.append(pos)
            ends.append(j)
        pos = j + 1
    return data, starts, ends


def _bip39pass_mnemonics():
    """Famous/test mnemonics people actually reuse."""
    from .bip39 import mnemonic_from_entropy
    return [mnemonic_from_entropy(bytes(16)),
            mnemonic_from_entropy(bytes([0xFF]) * 16),
            " ".join(["abandon"] * 11 + ["about"]),
            " ".join(["legal", "winner", "thank", "year", "wave",
                      "sausage", "worth", "useful", "legal", "winner",
                      "thank", "yellow"])]


class Bip39PassGen:
    """index -> (mnemonic, passphrase word, path) -> privkey.

    Space = len(MNEMONICS) x wordlist_lines x len(PATHS)."""
    kind = "bip39pass"
    PATHS = ("m/84'/0'/0'/0/0", "m/49'/0'/0'/0/0",
             "m/44'/0'/0'/0/0", "m/86'/0'/0'/0/0")

    def __init__(self, wordlist: str):
        self.path = wordlist
        self._loaded = False

    def _load(self):
        if self._loaded:
            return
        self._data, self._starts, self._ends = _load_wordlist(self.path)
        self._loaded = True

    def space(self):
        self._load()
        return len(_bip39pass_mnemonics()) * len(self._starts) \
            * len(self.PATHS)

    def candidate(self, i):
        from .bip39 import (derive_path, seed_from_mnemonic)
        self._load()
        i = int(i)
        nm = len(_bip39pass_mnemonics())
        npaths = len(self.PATHS)
        per_word = nm * npaths
        wi = (i // per_word) % len(self._starts)
        sub = i % per_word
        pi = sub % npaths
        mi = sub // npaths
        word = self._data[self._starts[wi]:self._ends[wi]] \
            .rstrip(b"\r").decode("utf-8", errors="replace")
        mn = _bip39pass_mnemonics()[mi]
        seed = seed_from_mnemonic(mn, passphrase=word)
        return derive_path(seed, self.PATHS[pi])


# ------------------------------------------------------------------ kdf ---
# Single-hash / unsalted KDF shortcuts: MD5, SHA-1, plain or
# constant-salted SHA-256 of predictable inputs. Brainwallet tools that
# skipped PBKDF2/scrypt/argon2 land here.

_KDF_ALGOS = 6


def _kdf_digest(algo: int, w: bytes) -> bytes:
    if algo == 0:
        return hashlib.md5(w).digest()
    if algo == 1:
        return hashlib.sha1(w).digest()
    if algo == 2:
        return hashlib.sha256(w).digest()
    if algo == 3:
        return hashlib.sha256(b"bitcoin" + w).digest()
    if algo == 4:
        return hashlib.sha256(w + b"bitcoin").digest()
    return hashlib.sha256(w + b"\x00").digest()


class KdfWeakGen:
    """index -> (wordlist line, kdf algo) -> privkey.

    Space = wordlist_lines x _KDF_ALGOS."""
    kind = "kdf"

    def __init__(self, wordlist: str):
        self.path = wordlist
        self._loaded = False

    def _load(self):
        if self._loaded:
            return
        self._data, self._starts, self._ends = _load_wordlist(self.path)
        self._loaded = True

    def space(self):
        self._load()
        return len(self._starts) * _KDF_ALGOS

    def candidate(self, i):
        self._load()
        i = int(i)
        algo = i % _KDF_ALGOS
        wi = (i // _KDF_ALGOS) % len(self._starts)
        w = self._data[self._starts[wi]:self._ends[wi]] \
            .rstrip(b"\r")
        return _priv_from_bytes(_kdf_digest(algo, w))


# ------------------------------------------------------------------ dev ---
# Hardcoded / template / tutorial keys: SHA256 of strings developers
# actually paste into examples, tests, and docs.

_DEV_WORDS = [
    "test", "dev", "development", "example", "demo", "foo", "bar", "admin",
    "root", "user", "password", "pass", "passwd", "123456", "12345678",
    "123456789", "1234567890", "qwerty", "letmein", "welcome", "monkey",
    "dragon", "master", "shadow", "superman", "batman", "login", "starwars",
    "whatever", "freedom", "charlie", "donald", "iloveyou", "sunshine",
    "princess", "football", "baseball", "soccer", "hockey", "killer",
    "trustno1", "hunter", "hunter2", "satoshi", "nakamoto", "bitcoin",
    "btc", "ethereum", "eth", "crypto", "wallet", "privatekey", "privkey",
    "secret", "secretkey", "seed", "mnemonic", "brainwallet", "brain wallet",
    "hello world", "hello", "world", "foo bar", "lorem ipsum", "changeme",
    "default", "temp", "tmp", "guest", "toor", "passw0rd", "p@ssw0rd",
    "admin123", "root123", "test123", "dev123", "demo123", "user123",
    "key", "private", "public", "address", "correct horse battery staple",
    "all your base are belong to us", "to the moon", "hodl", "wagmi",
    "ngmi", "ser", "gm", "gn", "based on nothing",
]

_DEV_MUTS = 3   # sha256(lower), sha256(capitalize), sha256(upper)


class DevKeysGen:
    """index -> (dev word, case mutation) -> SHA256 -> privkey. Tiny."""
    kind = "dev"

    def space(self):
        return len(_DEV_WORDS) * _DEV_MUTS

    def candidate(self, i):
        i = int(i)
        mut = i % _DEV_MUTS
        wi = (i // _DEV_MUTS) % len(_DEV_WORDS)
        w = _DEV_WORDS[wi]
        if mut == 1:
            w = w.capitalize()
        elif mut == 2:
            w = w.upper()
        return _priv_from_bytes(hashlib.sha256(w.encode()).digest())


# ------------------------------------------------------------- file keys --
# Exposed / leaked / hardcoded private keys ingested from a file: one
# candidate per line (64-hex or decimal). index -> line number. Feed it
# normalized deduped lists (see kpool/import_keys.py).


class FileKeysGen:
    """index -> privkey parsed from line `index` of the key file.

    Lines may be 64-char hex (optional 0x) or decimal; blank lines and
    #-comments are skipped at load so indices stay dense."""
    kind = "file"

    def __init__(self, path: str):
        self.path = path
        self._keys = None

    def _load(self):
        if self._keys is not None:
            return
        keys = []
        seen = set()
        with open(self.path, "r", encoding="utf-8",
                  errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                try:
                    if s.lower().startswith("0x"):
                        k = int(s, 16)
                    elif all(c in "0123456789abcdefABCDEF"
                             for c in s) and len(s) == 64:
                        k = int(s, 16)
                    else:
                        k = int(s, 10)
                except ValueError:
                    continue
                if 1 <= k < N and k not in seen:
                    seen.add(k)
                    keys.append(k)
        self._keys = keys

    def space(self):
        self._load()
        return len(self._keys)

    def candidate(self, i):
        self._load()
        i = int(i)
        if not self._keys:
            return None
        return self._keys[i % len(self._keys)]


# ------------------------------------------------------------- java64 -----
# java.util.Random seeded with a full 64-bit value -- the real shape of
# System.currentTimeMillis() seeds (epoch ms ~1.7e12, exceeds 32 bits so
# pat-java's seed space can't reach it). Window-bounded like SrandGen;
# narrow the window with --t0/--t1 (epoch MILLISECONDS) once the creation
# time is approximately known.


class JavaMsGen:
    """index -> (epoch-ms seed, packing) -> privkey.

    Space = (T1-T0) ms x 2 packings. Defaults span 2010-01-01 ..
    2026-01-01 (~5e14 ms) -- only practical with a narrowed window."""
    kind = "java64"
    T0 = 1262304000000    # 2010-01-01T00:00:00Z
    T1 = 1767225600000    # 2026-01-01T00:00:00Z
    PACKS = 2

    def space(self):
        return (self.T1 - self.T0) * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        ms = self.T0 + i // self.PACKS
        outs = _java_stream(ms, 8)
        if pack == 0:
            b = b"".join((o & 0xFFFFFFFF).to_bytes(4, "little")
                         for o in outs)
        else:
            b = b"".join((o & 0xFFFFFFFF).to_bytes(4, "big")
                         for o in outs)
        return _priv_from_bytes(bytes(b[:32]))


# ------------------------------------------------------- more prng fams ---
# Round 3: additional non-CSPRNG families with distinct state/output
# behaviour vs what's already covered. All seeded by a 32-bit index
# (which subsumes time/PID/uptime seeds) x 2 output packings unless noted.

# -- .NET System.Random (subtractive Knuth RNG, MBIG=2^32) ---------------
_DOTNET_MBIG = 1 << 32


def _dotnet_stream(seed: int, nout: int):
    seed_arr = [0] * 56
    subtraction = (1 << 31) - 1 if seed == -(1 << 31) else abs(seed)
    mj = 161803398 - subtraction
    seed_arr[55] = mj
    mk = 1
    for i in range(1, 56):
        ii = (21 * i) % 55
        seed_arr[ii] = mk
        mk = mj - mk
        if mk < 0:
            mk += _DOTNET_MBIG
        mj = seed_arr[ii]
    for _ in range(4):
        for i in range(1, 56):
            seed_arr[i] -= seed_arr[1 + (i + 30) % 55]
            if seed_arr[i] < 0:
                seed_arr[i] += _DOTNET_MBIG
    inext, inextp = 0, 21
    out = []
    for _ in range(nout):
        loc_i = (inext + 1) % 55
        loc_p = (inextp + 1) % 55
        ret = seed_arr[loc_i] - seed_arr[loc_p]
        if ret < 0:
            ret += _DOTNET_MBIG
        seed_arr[loc_i] = ret
        inext, inextp = loc_i, loc_p
        out.append(ret)                    # 0..2^32-1
    return out


class DotNetGen:
    """index -> (32-bit seed, packing) -> privkey.

    Packings cover the two plausible NextBytes behaviours: one
    InternalSample per byte (low byte) vs 4 LE bytes per sample."""
    kind = "dotnet"
    PACKS = 2

    def space(self):
        return (1 << 32) * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        seed = i // self.PACKS
        outs = _dotnet_stream(seed if seed < (1 << 31)
                              else seed - (1 << 32), 40)
        if pack == 0:
            # NextBytes: low byte of each InternalSample
            b = bytes(o & 0xFF for o in outs[:32])
        else:
            b = b"".join((o & 0xFFFFFFFF).to_bytes(4, "little")
                         for o in outs[:8])
        return _priv_from_bytes(bytes(b[:32]))


# -- drand48 / lrand48 / mrand48 (POSIX 48-bit LCG) ----------------------
# X_{n+1} = (0x5DEECE66D * X_n + 0xB) mod 2^48; seed48 = (seed<<16)+0x330E.
# Outputs modelled as the 32-bit value X>>16 (covers lrand48/mrand48
# high-word usage and drand48 mantissa extraction).

_DRAND_MULT = 0x5DEECE66D
_DRAND_ADD = 0xB
_DRAND_MASK = (1 << 48) - 1


def _drand_stream(seed32: int, nout: int):
    x = ((seed32 & 0xFFFFFFFF) << 16 | 0x330E) & _DRAND_MASK
    out = []
    for _ in range(nout):
        x = (_DRAND_MULT * x + _DRAND_ADD) & _DRAND_MASK
        out.append(x >> 16)               # top 32 bits of 48-bit state
    return out


class DrandGen:
    """index -> (32-bit seed, packing) -> privkey. Space = 2^32 x 2."""
    kind = "drand"
    PACKS = 2

    def space(self):
        return (1 << 32) * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        seed = i // self.PACKS
        outs = _drand_stream(seed, 8)
        e = "little" if pack == 0 else "big"
        b = b"".join((o & 0xFFFFFFFF).to_bytes(4, e) for o in outs)
        return _priv_from_bytes(b)


# -- splitmix64 ----------------------------------------------------------
# state += 0x9E6779... wait golden gamma; z = mix(state). Used to seed
# PCG, hashers, and "just give me randomness" code everywhere.

_SM_GAMMA = 0x9E3779B97F4A7C15
_SM_MASK = (1 << 64) - 1


def _splitmix_stream(seed: int, nout: int):
    s = seed & _SM_MASK
    out = []
    for _ in range(nout):
        s = (s + _SM_GAMMA) & _SM_MASK
        z = s
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _SM_MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _SM_MASK
        out.append((z ^ (z >> 31)) & _SM_MASK)
    return out


class SplitMixGen:
    """index -> (32-bit seed, packing) -> privkey. Space = 2^32 x 2."""
    kind = "splitmix"
    PACKS = 2

    def space(self):
        return (1 << 32) * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        seed = i // self.PACKS
        outs = _splitmix_stream(seed, 4)     # 4 x 64-bit = 32 bytes
        b = b"".join(o.to_bytes(8, "little" if pack == 0 else "big")
                     for o in outs)
        return _priv_from_bytes(b)


# -- PCG32 ---------------------------------------------------------------
# state = 64-bit LCG (6364136223846793005, inc odd); output = xorshift/
# rotate of old state. pcg32_srandom(initstate, initseq).

_PCG_MULT = 6364136223846793005
_PCG_MASK = (1 << 64) - 1


def _pcg_stream(initstate: int, initseq: int, nout: int):
    state = 0
    inc = ((initseq << 1) | 1) & _PCG_MASK

    def adv():
        nonlocal state
        old = state
        state = (old * _PCG_MULT + inc) & _PCG_MASK
        return old

    adv()
    state = (state + initstate) & _PCG_MASK
    adv()
    out = []
    for _ in range(nout):
        old = adv()
        x = (((old >> 18) ^ old) >> 27) & 0xFFFFFFFF
        r = old >> 59
        out.append(((x >> r) | (x << ((-r) & 31))) & 0xFFFFFFFF)
    return out


class PcgGen:
    """index -> (32-bit initstate, initseq variant, packing).

    initseq variants: same-as-state and a fixed golden-ratio seq.
    Space = 2^32 x 2 x 2."""
    kind = "pcg"
    SEQS = 2
    PACKS = 2

    def space(self):
        return (1 << 32) * self.SEQS * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        i //= self.PACKS
        sq = i % self.SEQS
        seed = i // self.SEQS
        seq = seed if sq == 0 else 0x9E3779B9
        outs = _pcg_stream(seed, seq, 8)
        e = "little" if pack == 0 else "big"
        b = b"".join((o & 0xFFFFFFFF).to_bytes(4, e) for o in outs)
        return _priv_from_bytes(b)


# -- 64-bit LCGs ----------------------------------------------------------
# MMIX (Knuth), PCG-LCG, and NR64 constants; 32-bit seed space (the
# realistic seeding range for tools that took int seeds).

_LCG64S = {
    "mmix":  (6364136223846793005, 1442695040888963407),
    "pcglcg": (6364136223846793005, 1),
    "nr64":  (6364136223846793005, 11634580027462260723),
}


def _lcg64_stream(seed: int, mul: int, add: int, nout: int):
    s = seed & _SM_MASK
    out = []
    for _ in range(nout):
        s = (s * mul + add) & _SM_MASK
        out.append(s >> 32)              # high 32 bits
    return out


class Lcg64Gen:
    """index -> (32-bit seed, lcg64, extract) -> privkey.

    Space = 2^32 x len(_LCG64S) x len(_EXTRACTS)."""
    kind = "lcg64"

    def space(self):
        return (1 << 32) * len(_LCG64S) * len(_EXTRACTS)

    def candidate(self, i):
        i = int(i)
        extr = i % len(_EXTRACTS)
        i //= len(_EXTRACTS)
        lgi = i % len(_LCG64S)
        seed = i // len(_LCG64S)
        mul, add = list(_LCG64S.values())[lgi]
        outs = _lcg64_stream(seed, mul, add, 40)
        return _priv_from_bytes(_EXTRACTS[extr](outs))


# -- MT19937-64 -----------------------------------------------------------
# std::mt19937_64: 312-word 64-bit state, different init/twist/temper than
# mt32 -- a distinct stream even for the same seed.

_MT64_N, _MT64_M = 312, 156
_MT64_MASK = (1 << 64) - 1
_MT64_MATRIX = 0xB5026F5AA96619E9
_MT64_UM = 0xFFFFFFFF80000000
_MT64_LM = 0x7FFFFFFF


def _mt64_stream(seed: int, nout: int):
    mt = [0] * _MT64_N
    mt[0] = seed & _MT64_MASK
    for i in range(1, _MT64_N):
        mt[i] = (6364136223846793005 *
                 (mt[i - 1] ^ (mt[i - 1] >> 62)) + i) & _MT64_MASK
    idx = _MT64_N
    out = []

    def twist():
        nonlocal idx
        for i in range(_MT64_N):
            y = (mt[i] & _MT64_UM) | (mt[(i + 1) % _MT64_N] & _MT64_LM)
            mt[i] = mt[(i + _MT64_M) % _MT64_N] ^ (y >> 1)
            if y & 1:
                mt[i] ^= _MT64_MATRIX
        idx = 0

    while len(out) < nout:
        if idx >= _MT64_N:
            twist()
        y = mt[idx]
        idx += 1
        y ^= (y >> 29) & 0x5555555555555555
        y ^= (y << 17) & 0x71D67FFFEDA60000
        y ^= (y << 37) & 0xFFF7EEE000000000
        y ^= y >> 43
        out.append(y & _MT64_MASK)
    return out


class Mt64Gen:
    """index -> (32-bit seed, packing) -> privkey. Space = 2^32 x 2."""
    kind = "mt64"
    PACKS = 2

    def space(self):
        return (1 << 32) * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        seed = i // self.PACKS
        outs = _mt64_stream(seed, 4)       # 4 x 64-bit = 32 bytes
        b = b"".join(o.to_bytes(8, "little" if pack == 0 else "big")
                     for o in outs)
        return _priv_from_bytes(b)


# -- Ruby Random (MT19937 init_by_array) ---------------------------------
# Ruby seeds MT19937 via init_by_array(key[]) -- a DIFFERENT stream than
# init_genrand for the same integer. Model: single-element key [seed].

_MT_N = 624
_MT_M = 397


def _mt32_init_by_array(key):
    mt = [0] * _MT_N
    mt[0] = 19650218
    for i in range(1, _MT_N):
        mt[i] = (1812433253 * (mt[i - 1] ^ (mt[i - 1] >> 30)) + i) \
            & 0xFFFFFFFF
    i, j = 1, 0
    for _ in range(max(_MT_N, len(key))):
        mt[i] = ((mt[i] ^ ((mt[i - 1] ^ (mt[i - 1] >> 30)) * 1664525))
                 + key[j] + j) & 0xFFFFFFFF
        i += 1
        j += 1
        if i >= _MT_N:
            mt[0] = mt[_MT_N - 1]
            i = 1
        if j >= len(key):
            j = 0
    for _ in range(_MT_N - 1):
        mt[i] = ((mt[i] ^ ((mt[i - 1] ^ (mt[i - 1] >> 30)) * 1566083941))
                 - i) & 0xFFFFFFFF
        i += 1
        if i >= _MT_N:
            mt[0] = mt[_MT_N - 1]
            i = 1
    mt[0] = 0x80000000
    return mt


def _mt32_twist( mt, idx):
    for i in range(_MT_N):
        y = (mt[i] & 0x80000000) | (mt[(i + 1) % _MT_N] & 0x7FFFFFFF)
        mt[i] = mt[(i + _MT_M) % _MT_N] ^ (y >> 1)
        if y & 1:
            mt[i] ^= 0x9908B0DF
    return 0


def _ruby_stream(seed: int, nout: int):
    mt = _mt32_init_by_array([seed & 0xFFFFFFFF])
    idx = _MT_N
    out = []
    while len(out) < nout:
        if idx >= _MT_N:
            idx = _mt32_twist(mt, idx)
        y = mt[idx]
        idx += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        out.append(y & 0xFFFFFFFF)
    return out


class RubyGen:
    """index -> (32-bit seed, packing) -> privkey. Space = 2^32 x 2."""
    kind = "ruby"
    PACKS = 2

    def space(self):
        return (1 << 32) * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        seed = i // self.PACKS
        outs = _ruby_stream(seed, 8)
        e = "little" if pack == 0 else "big"
        b = b"".join((o & 0xFFFFFFFF).to_bytes(4, e) for o in outs)
        return _priv_from_bytes(b)


# ----------------------------------------------------- hash/kdf extras ---
# dsha: stronger-than-plain hash derivations brainwallet tools used:
# double-SHA256 (Bitcoin-native habit), SHA-512, SHA3-256, RIPEMD-160
# (padded). Wordlist-backed -> registered in sources.json.

_DSHA_ALGOS = 4


def _dsha_digest(algo: int, w: bytes) -> bytes:
    if algo == 0:
        return hashlib.sha256(hashlib.sha256(w).digest()).digest()
    if algo == 1:
        return hashlib.sha512(w).digest()
    if algo == 2:
        return hashlib.sha3_256(w).digest()
    try:
        return hashlib.new("ripemd160", w).digest().ljust(32, b"\x00")
    except Exception:
        return hashlib.sha256(w + b"ripemd-fallback").digest()


class DshaGen:
    """index -> (wordlist line, algo) -> privkey. Space = lines x 4."""
    kind = "dsha"

    def __init__(self, wordlist: str):
        self.path = wordlist
        self._loaded = False

    def _load(self):
        if self._loaded:
            return
        self._data, self._starts, self._ends = _load_wordlist(self.path)
        self._loaded = True

    def space(self):
        self._load()
        return len(self._starts) * _DSHA_ALGOS

    def candidate(self, i):
        self._load()
        i = int(i)
        algo = i % _DSHA_ALGOS
        wi = (i // _DSHA_ALGOS) % len(self._starts)
        w = self._data[self._starts[wi]:self._ends[wi]].rstrip(b"\r")
        return _priv_from_bytes(_dsha_digest(algo, w))


# -- PIN-length numeric passphrases ---------------------------------------
# sha256 of zero-padded digit strings (PINs, birthdays-as-numbers people
# actually type). Two algos: plain and +"bitcoin".

_PIN_ALGOS = 2
_PIN_LENGTHS = (4, 5, 6, 7, 8)


def _pin_offsets():
    offs = []
    t = 0
    for L in _PIN_LENGTHS:
        offs.append((L, t, 10 ** L))
        t += 10 ** L
    return offs, t


class PinGen:
    """index -> (length, value, algo) -> SHA256 -> privkey.

    Space = sum(10^L for L in 4..8) x 2 algos."""
    kind = "pin"

    def __init__(self):
        self._offs = None

    def _init(self):
        if self._offs is None:
            self._offs = _pin_offsets()

    def space(self):
        self._init()
        return self._offs[1] * _PIN_ALGOS

    def candidate(self, i):
        self._init()
        i = int(i)
        algo = i % _PIN_ALGOS
        j = i // _PIN_ALGOS
        for L, base, cnt in self._offs[0]:
            if j < base + cnt:
                v = j - base
                s = f"{v:0{L}d}".encode()
                if algo == 1:
                    s += b"bitcoin"
                return _priv_from_bytes(hashlib.sha256(s).digest())
        return None


# -- keyboard walks ---------------------------------------------------------
# sha256 of keyboard-pattern strings: rows, columns, diagonals, reverses,
# number row, shifted-symbol variants. Tiny curated table.

def _kb_strings():
    rows = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
            "1qaz2wsx", "qazwsx", "zaq12wsx", "!@#$%^&*()"]
    outs = set()
    for r in rows:
        for s in (r, r[::-1], r.upper(), r.capitalize()):
            outs.add(s)
            outs.add(s + "123")
            outs.add(s + "!")
    # columns on qwerty
    cols = ["qaz", "wsx", "edc", "rfv", "tgb", "yhn", "ujm",
            "qwe", "asd", "zxc", "123", "456", "789", "0"]
    for c in cols:
        outs.add(c)
        outs.add(c[::-1])
    # common walks
    for s in ("qazwsxedc", "1q2w3e4r", "q1w2e3r4", "zaq1xsw2",
              "asdfghjkl;", "zxcvbnm,./", "qwerty123", "1qazxsw2"):
        outs.add(s)
        outs.add(s.upper())
    return sorted(outs)


_KB = None


class KbWalkGen:
    """index -> (kb string, algo) -> SHA256 -> privkey. Tiny."""
    kind = "kb"
    ALGOS = 2     # raw, +"123"

    def space(self):
        global _KB
        if _KB is None:
            _KB = _kb_strings()
        return len(_KB) * self.ALGOS

    def candidate(self, i):
        global _KB
        if _KB is None:
            _KB = _kb_strings()
        i = int(i)
        algo = i % self.ALGOS
        s = _KB[(i // self.ALGOS) % len(_KB)]
        if algo == 1:
            s += "123"
        return _priv_from_bytes(hashlib.sha256(s.encode()).digest())


# -- structured mnemonics ---------------------------------------------------
# sha256 of human-structured BIP39-word sequences (NOT BIP39 seeds):
# same-word x12, word x11 + "about", sequential wordlist indices.
# Uses the bundled bip39_words.txt.

_MN = None


def _mn_strings():
    global _MN
    if _MN is not None:
        return _MN
    path = os.path.join(os.path.dirname(__file__), "bip39_words.txt")
    words = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            w = line.strip()
            if w:
                words.append(w)
    if len(words) != 2048:
        raise RuntimeError(f"bip39_words.txt has {len(words)} words")
    mns = []
    for w in words:
        mns.append(" ".join([w] * 12))
        mns.append(" ".join([w] * 11 + ["about"]))
    for i in range(2048):
        mns.append(" ".join(words[(i + j) % 2048] for j in range(12)))
    _MN = mns
    return mns


class MnemonicGen:
    """index -> (mnemonic string, algo) -> SHA256 -> privkey. Tiny."""
    kind = "mnemonic"
    ALGOS = 1

    def space(self):
        return len(_mn_strings()) * self.ALGOS

    def candidate(self, i):
        i = int(i)
        s = _mn_strings()[(i // self.ALGOS) % len(_mn_strings())]
        return _priv_from_bytes(hashlib.sha256(s.encode()).digest())


# -- calendar dates ----------------------------------------------------------
# sha256 of common date-string formats for 1950-2030. People used
# birthdays/anniversaries as "random" seeds.

_DATE_FORMATS = ("%Y%m%d", "%Y-%m-%d", "%d%m%Y", "%m/%d/%Y")


class DatesGen:
    """index -> (date, format, algo) -> SHA256 -> privkey.

    Space = valid dates x formats x 2 algos (raw, +"bitcoin")."""
    kind = "dates"
    ALGOS = 2

    def __init__(self):
        import datetime
        self._dates = []
        d = datetime.date(1950, 1, 1)
        end = datetime.date(2030, 12, 31)
        while d <= end:
            self._dates.append(d)
            d += datetime.timedelta(days=1)

    def space(self):
        return len(self._dates) * len(_DATE_FORMATS) * self.ALGOS

    def candidate(self, i):
        i = int(i)
        algo = i % self.ALGOS
        i //= self.ALGOS
        fi = i % len(_DATE_FORMATS)
        d = self._dates[(i // len(_DATE_FORMATS)) % len(self._dates)]
        s = d.strftime(_DATE_FORMATS[fi]).encode()
        if algo == 1:
            s += b"bitcoin"
        return _priv_from_bytes(hashlib.sha256(s).digest())


# ------------------------------------------------------------- registry ----

# ---------------------------------------------------- v8 / js rng -------
# V8 Math.random() = xorshift128+ on a 64-bit state pair. Real V8 seeds it
# from MurmurHash3 of platform entropy, but the exploitable keyspace is
# small seeds -> deterministic state. Common in JS brainwallet/vanity
# generators that did `Math.random()` bytes -> privkey.

def _splitmix64_next(x: int):
    x = (x + 0x9E3779B97F4A7C15) & _XS64_MASK
    z = x
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _XS64_MASK
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _XS64_MASK
    return x, (z ^ (z >> 31)) & _XS64_MASK


def _xs128p_stream(seed: int, nout: int):
    """xorshift128+ (V8 Math.random core) on a splitmix-seeded state."""
    x = seed & 0xFFFFFFFF or 1
    x, s0 = _splitmix64_next(x)
    x, s1 = _splitmix64_next(x)
    out = []
    for _ in range(nout):
        a = s0
        b = s1
        s0 = b
        a ^= (a << 23) & _XS64_MASK
        s1 = (a ^ b ^ (a >> 17) ^ (b >> 26)) & _XS64_MASK
        out.append((s1 + b) & _XS64_MASK)
    return out


class V8XsGen:
    """index -> (32-bit seed, packing) -> privkey. Space = 2^32 x 2."""
    kind = "v8xs"
    PACKS = 2

    def space(self):
        return (1 << 32) * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        seed = i // self.PACKS
        outs = _xs128p_stream(seed, 4)
        e = "little" if pack == 0 else "big"
        b = b"".join(o.to_bytes(8, e) for o in outs)
        return _priv_from_bytes(b)


# -------------------------------------------------------- php mt_rand ----
# PHP mt_rand() (< 7.1 era and still common): MT19937 seeded with
# init_genrand(seed), but php_mt_rand returns 31-bit values (top bit
# dropped). Brainwallet/vanity PHP scripts used it for "random" keys.

def _mt32_init_genrand(seed: int):
    mt = [0] * _MT_N
    mt[0] = seed & 0xFFFFFFFF
    for i in range(1, _MT_N):
        mt[i] = (1812433253 * (mt[i - 1] ^ (mt[i - 1] >> 30)) + i) \
            & 0xFFFFFFFF
    return mt


def _phpmt_stream(seed: int, nout: int):
    mt = _mt32_init_genrand(seed)
    idx = _MT_N
    out = []
    while len(out) < nout:
        if idx >= _MT_N:
            idx = _mt32_twist(mt, idx)
        y = mt[idx]
        idx += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        out.append((y >> 1) & 0x7FFFFFFF)   # PHP returns 31 bits
    return out


class PhpMtGen:
    """index -> (32-bit seed, packing) -> privkey. Space = 2^32 x 2."""
    kind = "phpmt"
    PACKS = 2

    def space(self):
        return (1 << 32) * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        seed = i // self.PACKS
        outs = _phpmt_stream(seed, 9)
        if pack == 0:
            b = b"".join((o & 0x7FFFFFFF).to_bytes(4, "little")
                         for o in outs[:8])
        else:
            b = b"".join((o & 0x7FFFFFFF).to_bytes(4, "big")
                         for o in outs[:8])
        return _priv_from_bytes(b[:32])


# ------------------------------------------------------ python random ----
# CPython random.seed(str/bytes): key = int.from_bytes(s + sha512(s))
# then init_by_array on its 32-bit limbs. Distinct from pat-ruby (int
# seeds) -- this covers scripts that did random.seed("password123").

def _pyrand_stream(seed32: int, nout: int):
    s = str(seed32).encode()
    a = int.from_bytes(s + hashlib.sha512(s).digest(), "big")
    nkey = max(1, (a.bit_length() + 31) // 32)
    key = [(a >> (32 * j)) & 0xFFFFFFFF for j in range(nkey)]
    mt = _mt32_init_by_array(key)
    idx = _MT_N
    out = []
    while len(out) < nout:
        if idx >= _MT_N:
            idx = _mt32_twist(mt, idx)
        y = mt[idx]
        idx += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        out.append(y & 0xFFFFFFFF)
    return out


class PyRandGen:
    """index -> (32-bit seed-string int, packing) -> privkey.

    Space = 2^32 seed-strings x 2 packings."""
    kind = "pyrand"
    PACKS = 2

    def space(self):
        return (1 << 32) * self.PACKS

    def candidate(self, i):
        i = int(i)
        pack = i % self.PACKS
        seed = i // self.PACKS
        outs = _pyrand_stream(seed, 8)
        e = "little" if pack == 0 else "big"
        b = b"".join((o & 0xFFFFFFFF).to_bytes(4, e) for o in outs)
        return _priv_from_bytes(b)


# ------------------------------------------------------ pass phrases ----
# Multi-word brainwallets: famous quotes, lyrics, and common passphrase
# patterns people actually typed into brainwallet.org-style tools.
# sha256(phrase) -> privkey (same derivation as pat-pass).

_PHRASES = (
    # famous quotes / sayings
    "to be or not to be", "that is the question", "i think therefore i am",
    "the only thing we have to fear is fear itself",
    "ask not what your country can do for you",
    "i have a dream", "we shall fight on the beaches",
    "the quick brown fox jumps over the lazy dog",
    "in the beginning god created the heaven and the earth",
    "four score and seven years ago",
    "it was the best of times it was the worst of times",
    "call me ishmael", "it is a truth universally acknowledged",
    "you had me at hello", "may the force be with you",
    "i'll be back", "here's looking at you kid",
    "the needs of the many outweigh the needs of the few",
    "with great power comes great responsibility",
    "i am your father", "why so serious",
    "the cake is a lie", "i find your lack of faith disturbing",
    # bitcoin / crypto culture
    "bitcoin is freedom", "bitcoin is hope", "bitcoin is money",
    "don't trust verify", "verify don't trust", "number go up",
    "to the moon", "diamond hands", "paper hands",
    "hodl", "stack sats", "buy bitcoin", "sound money",
    "bitcoin whitepaper", "satoshi nakamoto", "running bitcoin",
    "mastering bitcoin", "the bitcoin standard",
    "correct horse battery staple", "abandon ship", "not your keys",
    "not your coins", "be your own bank", "stay humble stack sats",
    # songs / lyrics
    "is this the real life", "is this just fantasy",
    "another brick in the wall", "we don't need no education",
    "hey jude", "let it be", "yesterday", "imagine there's no heaven",
    "bohemian rhapsody", "sweet child o mine", "smells like teen spirit",
    "loser", "enter sandman", "come as you are",
    "billie jean is not my lover", "shake it off",
    "bad romance", "rolling in the deep",
    # common multi-word passphrases
    "correcthorsebatterystaple", "thisisatest", "this is a test",
    "test test test", "one two three four", "password password",
    "letmein letmein", "welcome welcome", "admin admin",
    "iloveyou iloveyou", "monkey monkey", "dragon dragon",
    "sunshine sunshine", "princess princess", "football football",
    "baseball baseball", "trustno1 trustno1",
)

_PHRASE_WORDS = (
    "bitcoin", "satoshi", "crypto", "blockchain", "wallet", "private",
    "secret", "password", "money", "gold", "diamond", "moon", "rocket",
    "satoshi", "nakamoto", "vitalik", "ethereum", "defi", "hodl",
    "lambo", "wagmi", "ngmi", "fud", "whale", "miner", "halving",
    "genesis", "satoshi", "coin", "token", "exchange", "bank",
)

_PHRASE_SUFFIXES = ("", "1", "12", "123", "1234", "2024", "2025",
                    "!", "!!", "?", " ", " ", " ")


class PhraseGen:
    """index -> (phrase, suffix) -> sha256 -> privkey.

    Space = (famous phrases + common-word bigrams) x suffixes."""
    kind = "phrases"

    @staticmethod
    def _entries():
        ents = list(_PHRASES)
        # common-word bigrams -- people string two dictionary words
        seen = set(ents)
        for a in _PHRASE_WORDS:
            for b in _PHRASE_WORDS:
                if a != b:
                    p = f"{a} {b}"
                    if p not in seen:
                        seen.add(p)
                        ents.append(p)
        return ents

    def space(self):
        return len(self._entries()) * len(_PHRASE_SUFFIXES)

    def candidate(self, i):
        i = int(i)
        si = i % len(_PHRASE_SUFFIXES)
        ent = self._entries()[(i // len(_PHRASE_SUFFIXES))
                              % len(self._entries())]
        s = ent + _PHRASE_SUFFIXES[si]
        return _priv_from_bytes(hashlib.sha256(s.encode()).digest())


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
    if kind == "bip39mt":
        return Bip39MtGen()
    if kind == "lcg":
        return Lcg32Gen()
    if kind == "xorshift":
        return XorShiftGen()
    if kind == "java":
        return JavaGen()
    if kind == "glibc":
        g = GlibcGen()
        if "t0" in spec:
            g.T0 = int(spec["t0"])
        if "t1" in spec:
            g.T1 = int(spec["t1"])
        return g
    if kind == "bip39weak":
        return Bip39WeakGen()
    if kind == "mwc":
        return MwcGen()
    if kind == "pad32":
        return Pad32Gen()
    if kind == "bip39seq":
        return Bip39SeqGen()
    if kind == "bip39pass":
        return Bip39PassGen(spec["wordlist"])
    if kind == "kdf":
        return KdfWeakGen(spec["wordlist"])
    if kind == "dev":
        return DevKeysGen()
    if kind == "file":
        return FileKeysGen(spec["wordlist"])
    if kind == "java64":
        g = JavaMsGen()
        if "t0" in spec:
            g.T0 = int(spec["t0"])
        if "t1" in spec:
            g.T1 = int(spec["t1"])
        return g
    if kind == "dotnet":
        return DotNetGen()
    if kind == "drand":
        return DrandGen()
    if kind == "ruby":
        return RubyGen()
    if kind == "mt64":
        return Mt64Gen()
    if kind == "splitmix":
        return SplitMixGen()
    if kind == "pcg":
        return PcgGen()
    if kind == "lcg64":
        return Lcg64Gen()
    if kind == "dsha":
        return DshaGen(spec["wordlist"])
    if kind == "pin":
        return PinGen()
    if kind == "kb":
        return KbWalkGen()
    if kind == "mnemonic":
        return MnemonicGen()
    if kind == "dates":
        return DatesGen()
    if kind == "v8xs":
        return V8XsGen()
    if kind == "phpmt":
        return PhpMtGen()
    if kind == "pyrand":
        return PyRandGen()
    if kind == "phrases":
        return PhraseGen()
    raise ValueError(f"unknown pattern kind {kind!r}")


# Default pattern -> source-name suffix used in sources.json / --source.
DEFAULT_PATTERN_KINDS = ("mt32", "srand", "hex", "bip39mt",
                         "lcg", "xorshift", "java", "glibc", "bip39weak",
                         "mwc", "pad32", "bip39seq", "bip39pass", "kdf",
                         "dev", "file", "java64", "dotnet", "drand",
                         "ruby", "mt64", "splitmix", "pcg", "lcg64",
                         "dsha", "pin", "kb", "mnemonic", "dates",
                         "v8xs", "phpmt", "pyrand", "phrases")
