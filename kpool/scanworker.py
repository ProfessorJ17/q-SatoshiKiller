"""Reference sequential-key scan worker (Python).

Connects to kpool's scan server, grabs unscanned ranges, scans them
linearly, reports units and any hits.

Balance checking: the worker needs a set of "addresses that have ever had
a balance" to test candidates against -- checking every derived address
against a live API is far too slow. Build the watchlist from any
address-with-balance dump (blockchair, your own node's addrindex, or the
list privatekeys.pw-style sites publish). One address per line in
--watchlist FILE. Without a watchlist the worker still scans and reports
progress but can never confirm hits (hits are server-validated anyway,
so false positives are impossible -- the watchlist only affects recall).

Usage:
  python -m kpool.scanworker --pool 127.0.0.1:17410 \
      --worker 1YourBtcAddr --watchlist watchlist.txt [--source seq-low]
"""

import argparse
import asyncio
import hashlib
import json
import os
import sys
import time

from coincurve import PrivateKey

from . import crypto
from .scanserver import _b58check, hash160


class ScanClient:
    def __init__(self, host, port, worker, source=None, unit_cap=None,
                 use_gpu=False):
        self.addr = (host, port)
        self.worker = worker
        self.source = source
        self.unit_cap = unit_cap
        self.watch = set()
        self.use_gpu = use_gpu
        self._gpu = None
        self._reader = self._writer = None

    async def connect(self):
        self._reader, self._writer = await asyncio.open_connection(*self.addr)
        await self._send({"op": "hello", "worker": self.worker})
        return await self._recv_op("hello_ok", "error")

    async def _send(self, obj):
        self._writer.write((json.dumps(obj) + "\n").encode())
        await self._writer.drain()

    async def _recv(self):
        line = await self._reader.readline()
        return json.loads(line) if line else {}

    async def _recv_op(self, *expected):
        """Read until a response with one of `expected` ops arrives.
        Async hit_notice/error messages are printed and skipped so they
        can't desync the request/response stream."""
        while True:
            msg = await self._recv()
            op = msg.get("op")
            if op in expected:
                return msg
            if op == "hit_notice":
                print(f"[worker] HIT elsewhere: {msg.get('address')} "
                      f"({msg.get('amount_sats'):,} sats)")
            elif op == "error":
                print(f"[worker] server error: {msg.get('why')}")
            elif not op:
                return msg

    async def run(self, max_units=None, workers: int = 1):
        resp = await self.connect()
        print(f"[worker] {resp}")
        units = 0
        while True:
            if self.source:
                await self._send({"op": "work", "source": self.source})
            else:
                # pick the least-covered source
                await self._send({"op": "sources"})
                s = await self._recv_op("sources", "error")
                items = s.get("items", [])
                if not items:
                    print("[worker] no sources"); return
                self.source = min(items, key=lambda i: i["pct"])["name"]
                await self._send({"op": "work", "source": self.source})
            a = await self._recv_op("assignment", "exhausted", "error")
            if a.get("op") == "exhausted":
                print(f"[worker] source {a.get('source')} exhausted")
                self.source = None
                continue
            if a.get("op") != "assignment":
                print(f"[worker] unexpected {a}"); return
            start, end = int(a["start"]), int(a["end"])
            print(f"[worker] assigned {a['source']} [{start},{end}) "
                  f"({a['keys']:,} keys)")
            hits = await self.scan_range(start, end, workers)
            await self._send({"op": "unit_done", "start": start, "end": end})
            r = await self._recv_op("credited", "error")
            print(f"[worker] credited {r.get('units', 0):,} units")
            units += 1
            for h in hits:
                await self._send({"op": "hit", "privkey_hex": h})
                hr = await self._recv_op("hit_result", "error")
                print(f"[worker] hit result: {hr}")
            if max_units and units >= max_units:
                return

    async def scan_range(self, start: int, end: int, workers: int = 1):
        """Scan [start,end); returns hit privkey hexes."""
        if self.use_gpu:
            return await asyncio.get_event_loop().run_in_executor(
                None, self._gpu_scan, start, end)
        if workers <= 1 or (end - start) < workers * 1000:
            return await asyncio.get_event_loop().run_in_executor(
                None, _scan_chunk_impl, start, end, self.watch)
        import multiprocessing as mp
        span = end - start
        bounds = [(start + span * i // workers,
                   start + span * (i + 1) // workers) for i in range(workers)]
        ctx = mp.get_context("spawn")
        with ctx.Pool(workers) as pool:
            results = pool.starmap(
                _scan_chunk_impl, [(s, e, self.watch) for s, e in bounds])
        return [h for sub in results for h in sub]

    def _gpu_scan(self, start: int, end: int):
        if self._gpu is None:
            from .gpu.gpuscan import GPUScanner
            self._gpu = GPUScanner()
        hits = self._gpu.scan_range(start, end, self.watch)
        return [f"{k:064x}" for k in hits]


def _scan_chunk_impl(start: int, end: int, watch: set):
    """Sequential scan of [start,end); returns hit privkey hexes.

    `watch` is a set of 20-byte hash160 values (bytes). We compare the
    pubkey hash160 directly -- no base58 encoding on the hot path. The
    server re-derives the actual address(es) from any submitted privkey,
    so the worker never needs address encoding at all.
    """
    hits = []
    t0 = time.time()
    done = 0
    for k in range(start, end):
        pub = PrivateKey(k.to_bytes(32, "big")).public_key
        h_c = hash160(pub.format(compressed=True))
        if h_c in watch:
            hits.append(f"{k:064x}")
        else:
            h_u = hash160(pub.format(compressed=False))
            if h_u in watch:
                hits.append(f"{k:064x}")
        done += 1
        if done % 500_000 == 0:
            rate = done / (time.time() - t0)
            print(f"  pid{os.getpid()} {done:,}/{end-start:,} "
                  f"@ {rate:,.0f}/s", flush=True)
    return hits


def addr_to_hash160(addr: str):
    """Base58Check P2PKH address -> 20-byte hash160 (bytes), or None."""
    n = 0
    for ch in addr:
        n = n * 58 + _B58.index(ch)
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    pad = len(addr) - len(addr.lstrip("1"))
    raw = b"\x00" * pad + b
    if len(raw) != 25:
        return None
    payload, ck = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != ck:
        return None
    if payload[0] != 0x00:
        return None
    return payload[1:]


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def load_watch(path: str) -> set:
    """Watchlist file -> set of 20-byte hash160. Accepts one per line:
    base58 P2PKH addresses OR 40-char hex hash160s."""
    watch = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            if len(s) == 40 and all(c in "0123456789abcdefABCDEF"
                                    for c in s):
                watch.add(bytes.fromhex(s))
            else:
                h = addr_to_hash160(s)
                if h:
                    watch.add(h)
    return watch


def main():
    ap = argparse.ArgumentParser(prog="kpool-scanworker")
    ap.add_argument("--pool", required=True, help="host:port")
    ap.add_argument("--worker", required=True, help="BTC payout address")
    ap.add_argument("--source", default=None)
    ap.add_argument("--watchlist", default=None)
    ap.add_argument("--workers", type=int, default=1,
                    help="CPU worker processes (default 1, try 6)")
    ap.add_argument("--gpu", action="store_true",
                    help="use OpenCL GPU scanner (~0.7Mkeys/s on GTX 1050 Ti)")
    ap.add_argument("--max-units", type=int, default=None)
    args = ap.parse_args()

    host, port = args.pool.rsplit(":", 1)
    c = ScanClient(host, int(port), args.worker, args.source,
                   use_gpu=args.gpu)
    if args.watchlist:
        c.watch = load_watch(args.watchlist)
        print(f"[worker] watchlist: {len(c.watch):,} hash160s")
    asyncio.run(c.run(args.max_units, workers=args.workers))


if __name__ == "__main__":
    main()
