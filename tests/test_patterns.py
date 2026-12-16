"""Tests for low-entropy pattern generators, pattern scan mode, and bloom."""
import hashlib
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from kpool import crypto
from kpool.patterns import (HexPatGen, Mt32Gen, PassphraseGen, SrandGen,
                            build_generator, _priv_from_bytes, _mt_bytes)
from kpool.scanworker import _pattern_chunk_impl, hash160
from kpool.sources import SourceRegistry
from kpool.bloom import BloomFilter
from coincurve import PrivateKey

N = crypto.N


def test_mt19937_matches_std_reference():
    # canonical MT19937 init_genrand reference vector: seed 5489
    b = _mt_bytes(5489)
    assert int.from_bytes(b[:4], "little") == 3499211612
    assert int.from_bytes(b[4:8], "little") == 581869302


def test_mt32_space_and_determinism():
    g = Mt32Gen()
    assert g.space() == (1 << 32) * 5
    a, b = g.candidate(0), g.candidate(12345)
    assert a == g.candidate(0) and b == g.candidate(12345)
    for k in (a, b):
        assert 1 <= k < N
    assert a != b


def test_srand_space_and_range():
    g = SrandGen()
    expected = (g.T1 - g.T0) * g.NLCG * g.NEXTR
    assert g.space() == expected
    for i in (0, 1, g.space() // 2, g.space() - 1):
        k = g.candidate(i)
        assert 1 <= k < N
    assert g.candidate(7) == g.candidate(7)


def test_srand_custom_window():
    g = SrandGen()
    g.T0, g.T1 = 1000, 1010
    assert g.space() == 10 * g.NLCG * g.NEXTR


def test_hexpat_space_and_range():
    g = HexPatGen()
    assert g.space() > 65000
    for i in (0, 1, g.space() - 1):
        assert 1 <= g.candidate(i) < N


def test_passphrase_space_and_sha256(tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("password\nhunter2\nletmein\n")
    g = PassphraseGen(str(wl))
    from kpool.patterns import _MUT_COUNT
    assert g.space() == 3 * _MUT_COUNT
    # index 0 -> word 'password', mutation 0 -> identity -> SHA256(word)
    expect = int.from_bytes(hashlib.sha256(b"password").digest(),
                            "big") % (N - 1) + 1
    assert g.candidate(0) == expect
    # deterministic + in range
    assert g.candidate(5) == g.candidate(5)
    assert 1 <= g.candidate(2 * _MUT_COUNT + 3) < N


def test_build_generator_errors():
    with pytest.raises(ValueError):
        build_generator({"kind": "nope"})
    g = build_generator({"kind": "srand", "t0": 5, "t1": 9})
    assert isinstance(g, SrandGen)


def test_priv_from_bytes_range():
    for _ in range(100):
        k = _priv_from_bytes(os.urandom(32))
        assert 1 <= k < N


def _watch_for_priv(priv: int):
    pub = PrivateKey(priv.to_bytes(32, "big")).public_key
    return {hash160(pub.format(compressed=True))}


def test_pattern_chunk_finds_planted_key():
    g = Mt32Gen()
    idx = 424242
    priv = g.candidate(idx)
    watch = _watch_for_priv(priv)
    # scan a window containing the index
    hits = _pattern_chunk_impl({"kind": "mt32"}, idx - 10, idx + 10,
                               watch, None)
    assert f"{priv:064x}" in hits
    # and a window NOT containing it finds nothing
    hits2 = _pattern_chunk_impl({"kind": "mt32"}, idx + 100, idx + 200,
                                watch, None)
    assert hits2 == []


def test_pattern_chunk_uncompressed_pubkey():
    g = HexPatGen()
    idx = 5
    priv = g.candidate(idx)
    pub = PrivateKey(priv.to_bytes(32, "big")).public_key
    watch = {hash160(pub.format(compressed=False))}
    hits = _pattern_chunk_impl({"kind": "hex"}, idx, idx + 1, watch, None)
    assert f"{priv:064x}" in hits


def test_bip39_seed_known_vector():
    """Official BIP39 vector (entropy 7f..7f, passphrase 'TREZOR')."""
    from kpool.bip39 import seed_from_mnemonic
    mn = ("legal winner thank year wave sausage worth useful legal "
          "winner thank yellow")
    seed = seed_from_mnemonic(mn, "TREZOR")
    assert seed.hex() == (
        "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd"
        "6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607")


def test_bip32_master_and_ckd_vectors():
    """Official BIP32 test vector 1."""
    from kpool.bip39 import master_from_seed, ckd_priv
    seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    k, c = master_from_seed(seed)
    assert f"{k:064x}" == (
        "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
    assert c.hex() == (
        "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508")
    k0, c0 = ckd_priv(k, c, 0x80000000)   # m/0'
    assert f"{k0:064x}" == (
        "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea")
    assert c0.hex() == (
        "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141")


def test_mnemonic_from_entropy_vector():
    """BIP39: zero entropy -> 'abandon' x11 + 'about'."""
    from kpool.bip39 import mnemonic_from_entropy
    mn = mnemonic_from_entropy(bytes(16))
    assert mn == " ".join(["abandon"] * 11 + ["about"])


def test_bip39mt_space_determinism():
    from kpool.patterns import Bip39MtGen
    g = Bip39MtGen()
    assert g.space() == (1 << 32) * 5 * 2
    k1, k2 = g.candidate(0), g.candidate(123456789)
    assert g.candidate(0) == k1
    assert 1 <= k1 < N and 1 <= k2 < N


def test_mt32_variants_cover_seeds():
    """Every seed still reachable; variants are distinct slices."""
    g = Mt32Gen()
    assert g.space() == (1 << 32) * 5
    # index 0 -> seed 0 variant 0; index 4 -> seed 0 variant 4
    a = g.candidate(0)
    b = g.candidate(4)
    assert a != b
    # variant 0 of seed s == old _mt_bytes(s)
    assert g.candidate(5 * 7) == _priv_from_bytes(_mt_bytes(7))


def test_lcg_space_determinism_range():
    g = build_generator({"kind": "lcg"})
    assert g.space() == (1 << 32) * 4 * 2
    for i in (0, 1, g.space() // 2, g.space() - 1):
        k = g.candidate(i)
        assert 1 <= k < N
    assert g.candidate(99) == g.candidate(99)


def test_xorshift_space_determinism_range():
    g = build_generator({"kind": "xorshift"})
    assert g.space() == (1 << 32) * 2 * 4
    for i in (0, 1, g.space() // 2, g.space() - 1):
        assert 1 <= g.candidate(i) < N
    assert g.candidate(77) == g.candidate(77)
    # different packings of the same seed differ
    assert g.candidate(0) != g.candidate(1)


def test_java_space_determinism_range():
    g = build_generator({"kind": "java"})
    assert g.space() == (1 << 32) * 2
    for i in (0, 1, g.space() // 2, g.space() - 1):
        assert 1 <= g.candidate(i) < N
    assert g.candidate(55) == g.candidate(55)


def test_glibc_space_determinism_range():
    g = build_generator({"kind": "glibc"})
    expected = (g.T1 - g.T0) * g.NEXTR
    assert g.space() == expected
    for i in (0, 1, g.space() // 2, g.space() - 1):
        assert 1 <= g.candidate(i) < N
    assert g.candidate(33) == g.candidate(33)


def test_bip39weak_space_determinism_range():
    g = build_generator({"kind": "bip39weak"})
    assert g.space() > 100000
    for i in (0, 1, g.space() // 2, g.space() - 1):
        assert 1 <= g.candidate(i) < N
    assert g.candidate(12) == g.candidate(12)


def test_mwc_pad32_bip39seq_dev_spaces():
    for kind, mult in (("mwc", (1 << 32) * 2 * 2),
                       ("pad32", (1 << 32) * 8),
                       ("dev", None)):
        g = build_generator({"kind": kind})
        if mult:
            assert g.space() == mult
        for i in (0, 1, g.space() - 1):
            assert 1 <= g.candidate(i) < N
        assert g.candidate(3) == g.candidate(3)
    g = build_generator({"kind": "bip39seq"})
    assert g.space() > 1000
    assert 1 <= g.candidate(0) < N


def test_wordlist_gens(tmp_path):
    wl = tmp_path / "w.txt"
    wl.write_text("alpha\nbeta\ngamma\n")
    from kpool.patterns import (Bip39PassGen, KdfWeakGen,
                                _bip39pass_mnemonics)
    bp = Bip39PassGen(str(wl))
    assert bp.space() == 4 * 3 * 2
    k = build_generator({"kind": "kdf", "wordlist": str(wl)})
    assert k.space() == 3 * 6
    for i in (0, 5, k.space() - 1):
        assert 1 <= k.candidate(i) < N
    assert 1 <= bp.candidate(0) < N


def test_filekeys_and_java64(tmp_path):
    kf = tmp_path / "keys.txt"
    kf.write_text("# comment\n"
                  "0000000000000000000000000000000000000000000000000000000000000001\n"
                  "0x2\n3\nnotakey\n"
                  "0000000000000000000000000000000000000000000000000000000000000001\n")
    g = build_generator({"kind": "file", "wordlist": str(kf)})
    assert g.space() == 3           # deduped: 1 appears twice
    assert g.candidate(0) == 1 and g.candidate(1) == 2 \
        and g.candidate(2) == 3
    j = build_generator({"kind": "java64",
                         "t0": 1700000000000, "t1": 1700000001000})
    assert j.space() == 2000
    for i in (0, 1, 1999):
        assert 1 <= j.candidate(i) < N
    assert j.candidate(7) == j.candidate(7)


def test_registry_includes_new_pattern_sources():
    reg = SourceRegistry()
    for name in ("pat-lcg", "pat-xorshift", "pat-java", "pat-glibc",
                 "pat-bip39weak", "pat-mwc", "pat-pad32", "pat-bip39seq",
                 "pat-dev"):
        assert name in reg.names()
    from kpool.patterns import (Bip39WeakGen, GlibcGen, JavaGen, Lcg32Gen,
                                XorShiftGen)
    for name, gen in (("pat-lcg", Lcg32Gen()), ("pat-xorshift", XorShiftGen()),
                      ("pat-java", JavaGen()), ("pat-glibc", GlibcGen()),
                      ("pat-bip39weak", Bip39WeakGen())):
        assert reg.total_keys(name) == gen.space()


def test_registry_has_pattern_defaults():
    reg = SourceRegistry()
    for name in ("pat-mt32", "pat-srand", "pat-hex", "pat-bip39-mt32",
                 "seq-low"):
        assert name in reg.names()
    # index spaces match generator spaces
    from kpool.patterns import (Bip39MtGen, HexPatGen, Mt32Gen, SrandGen)
    for name, gen in (("pat-mt32", Mt32Gen()), ("pat-srand", SrandGen()),
                      ("pat-hex", HexPatGen()),
                      ("pat-bip39-mt32", Bip39MtGen())):
        assert reg.total_keys(name) == gen.space()


def test_bloom_roundtrip(tmp_path):
    items = [os.urandom(20) for _ in range(1000)]
    bf = BloomFilter.create(1000, 32)
    for it in items:
        bf.add(it)
    path = str(tmp_path / "b.bin")
    bf.save(path)
    bf2 = BloomFilter.open(path)
    try:
        for it in items:
            assert bf2.contains(it)
        # FP sanity: ~1e-7 expected at 32 bits/item
        fps = sum(bf2.contains(os.urandom(20)) for _ in range(20000))
        assert fps <= 5, f"FP rate too high: {fps}/20000"
    finally:
        bf2.close()


def test_bloom_in_scan_chunk(tmp_path):
    """Sequential CPU path honours --bloom files."""
    from kpool.scanworker import _scan_chunk_impl
    priv = 777
    watch = _watch_for_priv(priv)
    bf = BloomFilter.create(10, 32)
    for h in watch:
        bf.add(h)
    path = str(tmp_path / "w.bin")
    bf.save(path)
    hits = _scan_chunk_impl(770, 785, set(), path)
    assert f"{priv:064x}" in hits


def test_round3_prng_gens():
    """New PRNG-family generators: deterministic, in-range, distinct."""
    from kpool.patterns import (DatesGen, DotNetGen, DrandGen, KbWalkGen,
                                Lcg64Gen, MnemonicGen, Mt64Gen, PcgGen,
                                PinGen, RubyGen, SplitMixGen)
    gens = [DotNetGen(), DrandGen(), RubyGen(), Mt64Gen(), SplitMixGen(),
            PcgGen(), Lcg64Gen(), PinGen(), KbWalkGen(), MnemonicGen(),
            DatesGen()]
    seen = set()
    for g in gens:
        assert g.space() > 0
        c0 = g.candidate(0)
        c1 = g.candidate(1)
        assert c0 and c1 and c0 != c1
        assert 0 < c0 < (1 << 256)
        seen.add((g.kind, c0))
    assert len(seen) == len(gens)          # no two gens share c0


def test_dsha_gen(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("password\nhunter2\n\n", encoding="utf-8")
    from kpool.patterns import DshaGen
    g = DshaGen(str(wl))
    assert g.space() == 2 * 4             # 2 lines x 4 algos
    from kpool.patterns import _priv_from_bytes
    c = g.candidate(0)
    assert c == _priv_from_bytes(
        hashlib.sha256(hashlib.sha256(b"password").digest()).digest())
