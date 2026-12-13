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
    assert g.space() == 1 << 32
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


def test_registry_has_pattern_defaults():
    reg = SourceRegistry()
    for name in ("pat-mt32", "pat-srand", "pat-hex", "seq-low"):
        assert name in reg.names()
    # index spaces match generator spaces
    from kpool.patterns import Mt32Gen, SrandGen, HexPatGen
    for name, gen in (("pat-mt32", Mt32Gen()), ("pat-srand", SrandGen()),
                      ("pat-hex", HexPatGen())):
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
