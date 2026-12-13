"""Bloom filter for huge address watchlists (tens of millions of entries).

A Python set of 50M x 20-byte hash160s costs >3 GB; a Bloom filter at
~32 bits/item costs ~200 MB with a false-positive rate around 1e-7 --
rare enough that the occasional false candidate just gets rejected by the
server's balance check.

File format (little-endian):
  magic   8 bytes  b"KBLM0001"
  m_bits  u64      number of bits in the filter
  k       u32      number of hash functions
  count   u64      items inserted (informational)
  bits    ceil(m_bits/8) bytes, bit i of byte j = filter bit (j*8+i)

Hashes: blake2b(item, digest_size=8*k) -> k uint64 lanes, each mod m_bits.
"""

import hashlib
import mmap
import os
import struct

MAGIC = b"KBLM0001"
_HEADER = struct.Struct("<8sQIQ")   # magic, m_bits, k, count


def _optimal_k(m_bits: int, n: int) -> int:
    import math
    if n <= 0:
        return 1
    return max(1, min(64, round((m_bits / n) * math.log(2))))


class BloomFilter:
    def __init__(self, m_bits: int, k: int = 0, count: int = 0):
        self.m_bits = m_bits
        self.k = k or _optimal_k(m_bits, max(count, 1))
        self.count = count
        nbytes = (m_bits + 7) // 8
        self._bits = bytearray(nbytes)
        self._mm = None          # set by open() for read-only mmap use
        self._off = 0            # header offset when _mm is used

    # -- membership ---------------------------------------------------------

    def _lanes(self, item: bytes):
        # blake2b caps at 64-byte digests -> 8 lanes per call; group byte
        # separates lane groups so k can exceed 8.
        for g in range((self.k + 7) // 8):
            d = hashlib.blake2b(item + bytes([g]),
                                digest_size=64).digest()
            for j in range(min(8, self.k - g * 8)):
                yield int.from_bytes(d[j * 8:(j + 1) * 8],
                                     "little") % self.m_bits

    def add(self, item: bytes):
        bits = self._bits
        for i in self._lanes(item):
            bits[i >> 3] |= 1 << (i & 7)
        self.count += 1

    def contains(self, item: bytes) -> bool:
        if self._mm is not None:
            bits, off = self._mm, self._off
        else:
            bits, off = self._bits, 0
        for i in self._lanes(item):
            if not (bits[off + (i >> 3)] >> (i & 7)) & 1:
                return False
        return True

    # -- persistence ---------------------------------------------------------

    def save(self, path: str):
        with open(path, "wb") as f:
            f.write(_HEADER.pack(MAGIC, self.m_bits, self.k, self.count))
            f.write(bytes(self._bits))

    @classmethod
    def create(cls, expected_items: int, bits_per_item: int = 32):
        """In-memory filter sized for ~expected_items entries."""
        m_bits = max(64, expected_items * bits_per_item)
        return cls(m_bits)

    @classmethod
    def open(cls, path: str):
        """Open an existing filter read-only (mmap, no big copy)."""
        with open(path, "rb") as f:
            head = f.read(_HEADER.size)
            magic, m_bits, k, count = _HEADER.unpack(head)
            if magic != MAGIC:
                raise ValueError(f"{path}: not a KBLM bloom file")
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        bf = cls.__new__(cls)
        bf.m_bits, bf.k, bf.count = m_bits, k, count
        bf._bits = None
        bf._mm = mm
        bf._off = _HEADER.size
        return bf

    def close(self):
        if self._mm is not None:
            self._mm.close()
            self._mm = None
