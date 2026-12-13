"""GPU scan host: OpenCL kernel driver + bloom-filter watchlist.

Requires pyopencl + an OpenCL GPU/CPU device (the GTX 1050 Ti works via
the NVIDIA OpenCL runtime -- CUDA is NOT required).

Usage:
    from kpool.gpu.gpuscan import GPUScanner
    gs = GPUScanner()                      # picks first GPU device
    hits = gs.scan_range(1, 1_000_000, nbits=20, watch=watch_set)
    # hits: list of int privkeys confirmed against `watch` (set of 20B hash160)
"""

import os
import struct

import numpy as np

CL_PATH = os.path.join(os.path.dirname(__file__), "scan.cl")


class GPUScanner:
    def __init__(self, device_index: int = 0, bloom_bits: int = 1 << 27):
        import pyopencl as cl
        self.cl = cl
        platforms = cl.get_platforms()
        dev = None
        for p in platforms:
            for d in p.get_devices():
                if d.type & cl.device_type.GPU:
                    dev = d
                    break
            if dev:
                break
        if dev is None and platforms:
            dev = platforms[0].get_devices()[0]
        if dev is None:
            raise RuntimeError("no OpenCL device found")
        self.ctx = cl.Context([dev])
        self.queue = cl.CommandQueue(self.ctx)
        self.dev = dev
        print(f"[gpuscan] device: {dev.name.strip()}")
        with open(CL_PATH, "r", encoding="utf-8") as f:
            src = f.read()
        self.prg = cl.Program(self.ctx, src).build()
        self.kernel = self.prg.scan_keys_seq
        self._bloom_bits = bloom_bits          # power of two, in BITS
        self._bloom_bytes = bloom_bits // 8
        self._bloom_buf = cl.Buffer(
            self.ctx, self.cl.mem_flags.READ_ONLY,
            self._bloom_bytes)
        self._max_out = 4096
        self._out_buf = cl.Buffer(
            self.ctx, self.cl.mem_flags.WRITE_ONLY,
            self._max_out * 16)
        self._count_buf = cl.Buffer(
            self.ctx, self.cl.mem_flags.WRITE_ONLY, 4)
        self._watch = None

    # -- bloom -----------------------------------------------------------------

    def _bloom_indices(self, h: bytes):
        mask = self._bloom_bits - 1
        i0 = int.from_bytes(h[0:4], "little") & mask
        i1 = int.from_bytes(h[7:11], "little") & mask
        i2 = int.from_bytes(h[14:18], "little") & mask
        return i0, i1, i2

    def set_watch(self, watch: set):
        """watch: set of 20-byte hash160 values."""
        arr = np.zeros(self._bloom_bytes, dtype=np.uint8)
        mask = self._bloom_bits - 1
        for h in watch:
            for idx in self._bloom_indices(h):
                arr[idx >> 3] |= np.uint8(1 << (idx & 7))
        cl_buf = self.cl.Buffer(self.ctx, self.cl.mem_flags.READ_ONLY | self.cl.mem_flags.COPY_HOST_PTR,
                           hostbuf=arr)
        # replace read-only buffer (kernel arg bound per-launch anyway)
        self._bloom_host = arr
        self._bloom_buf = cl_buf
        self._watch = set(watch)
        # false-positive estimate
        m = self._bloom_bits
        n = len(watch)
        k = 3
        fpr = (1 - np.exp(-k * n / m)) ** k
        print(f"[gpuscan] watchlist {n:,} hash160s, bloom {m/8/1e6:.0f}MB, "
              f"~{fpr:.2e} fp rate")

    # -- scan --------------------------------------------------------------------

    def scan_range(self, start: int, end: int, watch: set,
                   chunk: int = 4_000_000, gsize: int = 65536):
        """Scan [start,end). Returns list of confirmed hit privkeys (int)."""
        if watch is not self._watch:
            self.set_watch(watch)
        hits = []
        pos = start
        while pos < end:
            e = min(pos + chunk, end)
            hits.extend(self._launch(pos, e, gsize))
            pos = e
        return hits

    def _launch(self, start: int, end: int, gsize: int):
        import pyopencl as cl
        total = end - start
        nbits = max(1, (end - 1).bit_length())
        # k_start as 8 u32 LE limbs
        kstart = np.zeros(8, dtype=np.uint32)
        kstart[0] = start & 0xFFFFFFFF
        kstart[1] = (start >> 32) & 0xFFFFFFFF
        kstart[2] = (start >> 64) & 0xFFFFFFFF
        kstart[3] = (start >> 96) & 0xFFFFFFFF
        # ranges >2^128 unsupported by uint4 output path anyway
        assert start < (1 << 128)
        kbuf = self.cl.Buffer(self.ctx, self.cl.mem_flags.READ_ONLY | self.cl.mem_flags.COPY_HOST_PTR,
                         hostbuf=kstart)
        zero = np.zeros(1, dtype=np.uint32)
        self.cl.enqueue_copy(self.queue, self._count_buf, zero)
        run_len = 32
        nblocks = (total + run_len - 1) // run_len
        gs = min(nblocks, 1 << 18)
        self.kernel(self.queue, (gs,), None,
                    kbuf, np.uint32(nbits), np.uint64(total),
                    np.uint32(run_len),
                    self._bloom_buf, np.uint32(self._bloom_bits - 1),
                    self._out_buf, self._count_buf, np.uint32(self._max_out))
        cnt = np.zeros(1, dtype=np.uint32)
        self.cl.enqueue_copy(self.queue, cnt, self._count_buf)
        n = int(cnt[0])
        cands = []
        if n > 0:
            raw = np.zeros(self._max_out * 4, dtype=np.uint32)
            self.cl.enqueue_copy(self.queue, raw, self._out_buf)
            for i in range(min(n, self._max_out)):
                k = int(raw[i*4]) | (int(raw[i*4+1]) << 32) | \
                    (int(raw[i*4+2]) << 64) | (int(raw[i*4+3]) << 96)
                cands.append(k)
        # verify candidates exactly against watch set (hash160 both forms)
        confirmed = []
        for k in cands:
            if self._key_in_watch(k):
                confirmed.append(k)
        return confirmed

    def _key_in_watch(self, k: int) -> bool:
        from coincurve import PrivateKey
        import hashlib
        pub = PrivateKey(k.to_bytes(32, "big")).public_key
        for comp in (True, False):
            h = hashlib.new("ripemd160",
                            hashlib.sha256(pub.format(compressed=comp))
                            .digest()).digest()
            if h in self._watch:
                return True
        return False

    def benchmark(self, start=1, end=200_000):
        import time
        t = time.time()
        self.scan_range(start, end, set())
        dt = time.time() - t
        print(f"[gpuscan] {end-start:,} keys in {dt:.2f}s "
              f"= {(end-start)/dt/1e6:.2f} Mkeys/s")
        return (end - start) / dt
