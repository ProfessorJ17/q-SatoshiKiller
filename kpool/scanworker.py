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
                 use_gpu=False, pattern_spec=None, bloom_path=None):
        self.addr = (host, port)
        self.worker = worker
        self.source = source
        self.unit_cap = unit_cap
        self.watch = set()
        self.use_gpu = use_gpu
        self.pattern_spec = pattern_spec   # dict or None -> index-space mode
        self.bloom_path = bloom_path       # optional BloomFilter file
        # explicit --source means the operator pinned this worker: on
        # exhaustion/disable it exits instead of roaming to other sources
        self._pinned = source is not None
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
        if not line:
            raise ConnectionError("server closed connection")
        return json.loads(line)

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
        # reconnect loop: server restarts/crashes shouldn't kill the fleet.
        # scanned_ranges are only marked on unit_done, so a dropped unit
        # is simply reassigned -- no coverage is lost or double-counted.
        while True:
            try:
                await self._session(max_units, workers)
                return
            except (ConnectionError, OSError) as e:
                print(f"[worker] connection lost: {e}; retrying in 5s",
                      flush=True)
                self._reader = self._writer = None
                await asyncio.sleep(5)

    async def _session(self, max_units=None, workers: int = 1):
        resp = await self.connect()
        print(f"[worker] {resp}")
        if self.pattern_spec and self.use_gpu:
            print("[worker] --gpu ignored in pattern mode (CPU only)")
            self.use_gpu = False
        if self.pattern_spec and not self.source:
            self.source = f"pat-{self.pattern_spec['kind']}"
        if self.pattern_spec:
            await self._check_pattern_space()
        units = 0
        roams = 0   # consecutive source exhaustions without an assignment
        while True:
            if self.source:
                await self._send({"op": "work", "source": self.source})
            else:
                # pick the least-covered source
                await self._send({"op": "sources"})
                s = await self._recv_op("sources", "error")
                items = s.get("items", [])
                if not self.pattern_spec:
                    # literal-key workers (seq/GPU) must not consume pat-*
                    # index spaces -- those indices only mean something to
                    # the matching generator; scanning them as literal keys
                    # would falsely mark pattern coverage as done.
                    # Also skip admin-disabled sources so auto-pick never
                    # sends a worker into a source that will refuse it.
                    items = [i for i in items
                             if not i["name"].startswith("pat-")
                             and i.get("enabled", True)]
                if not items:
                    print("[worker] no sources"); return
                self.source = min(items, key=lambda i: i["pct"])["name"]
                await self._send({"op": "work", "source": self.source})
            a = await self._recv_op("assignment", "exhausted", "error")
            if a.get("op") == "exhausted":
                print(f"[worker] source {a.get('source')} "
                      f"{'disabled by admin' if a.get('disabled') else 'exhausted'}")
                if a.get("disabled") or self.pattern_spec:
                    # admin-disabled sources and pattern generators are
                    # pinned -- exit cleanly, don't wander
                    return
                # phase-follow: the server may serve only one "active"
                # source at a time; if ours was refused but another is
                # active, switch to it and keep working
                nxt = await self._active_source()
                if nxt and nxt != self.source:
                    print(f"[worker] following pool phase -> {nxt}")
                    self.source = nxt
                    self._pinned = True
                    roams = 0
                    continue
                if self._pinned:
                    # pinned to a source that isn't served right now
                    return
                self.source = None
                roams += 1
                if roams > 500:
                    # every reachable source is exhausted -- don't spin
                    # forever hammering the server for assignments
                    print("[worker] all sources exhausted; exiting")
                    return
                continue
            if a.get("op") != "assignment":
                print(f"[worker] unexpected {a}"); return
            start, end = int(a["start"]), int(a["end"])
            roams = 0
            print(f"[worker] assigned {a['source']} [{start},{end}) "
                  f"({a['keys']:,} keys)")
            hits = await self.scan_range(start, end, workers)
            await self._send({"op": "unit_done", "source": a["source"],
                              "start": start, "end": end})
            r = await self._recv_op("credited", "error")
            print(f"[worker] credited {r.get('units', 0):,} units")
            units += 1
            for h in hits:
                await self._send({"op": "hit", "privkey_hex": h})
                hr = await self._recv_op("hit_result", "error")
                print(f"[worker] hit result: {hr}")
            if max_units and units >= max_units:
                return

    async def _active_source(self):
        """Ask the server which source is phase-active (if any)."""
        try:
            await self._send({"op": "sources"})
            s = await self._recv_op("sources", "error")
            for it in s.get("items", []):
                if it.get("active") and it.get("enabled", True):
                    return it["name"]
        except Exception:
            pass
        return None

    async def _check_pattern_space(self):
        """Warn if the local generator's space doesn't match the server
        source's registered range size (coverage would drift)."""
        if getattr(self, "_space_checked", False):
            return
        self._space_checked = True
        try:
            from .patterns import build_generator
            gen = build_generator(self.pattern_spec)
            space = gen.space()
        except Exception as e:
            print(f"[worker] pattern init failed: {e}")
            return
        src = self.source or f"pat-{self.pattern_spec['kind']}"
        await self._send({"op": "sources"})
        s = await self._recv_op("sources", "error")
        for it in s.get("items", []):
            if it.get("name") == src:
                total = it.get("keys_total", 0)
                if total and total != space:
                    print(f"[worker] WARNING: generator space {space:,} "
                          f"!= server source {src} total {total:,} -- "
                          f"coverage will drift; fix wordlist/sources.json")
                else:
                    print(f"[worker] pattern space OK: {space:,} "
                          f"candidates in {src}")
                return
        print(f"[worker] WARNING: source {src} not registered on server")

    async def scan_range(self, start: int, end: int, workers: int = 1):
        """Scan [start,end); returns hit privkey hexes.

        Pattern mode: [start,end) is a GENERATOR INDEX range -- each i maps
        to one candidate privkey via patterns.build_generator."""
        if self.pattern_spec:
            return await self._pattern_scan(start, end, workers)
        if self.use_gpu:
            return await asyncio.get_event_loop().run_in_executor(
                None, self._gpu_scan, start, end)
        if workers <= 1 or (end - start) < workers * 1000:
            return await asyncio.get_event_loop().run_in_executor(
                None, _scan_chunk_impl, start, end, self.watch,
                self.bloom_path)
        import multiprocessing as mp
        span = end - start
        bounds = [(start + span * i // workers,
                   start + span * (i + 1) // workers) for i in range(workers)]
        ctx = mp.get_context("spawn")
        with ctx.Pool(workers) as pool:
            results = pool.starmap(
                _scan_chunk_impl,
                [(s, e, self.watch, self.bloom_path) for s, e in bounds])
        return [h for sub in results for h in sub]

    def _gpu_scan(self, start: int, end: int):
        if self._gpu is None:
            from .gpu.gpuscan import GPUScanner
            self._gpu = GPUScanner()
        hits = self._gpu.scan_range(start, end, self.watch)
        return [f"{k:064x}" for k in hits]

    async def _pattern_scan(self, start: int, end: int, workers: int):
        """Scan generator-index range [start,end) for pattern sources."""
        loop = asyncio.get_event_loop()
        if workers <= 1 or (end - start) < workers * 1000:
            return await loop.run_in_executor(
                None, _pattern_chunk_impl,
                self.pattern_spec, start, end, self.watch, self.bloom_path)
        import multiprocessing as mp
        span = end - start
        bounds = [(start + span * i // workers,
                   start + span * (i + 1) // workers) for i in range(workers)]
        ctx = mp.get_context("spawn")
        with ctx.Pool(workers) as pool:
            results = pool.starmap(
                _pattern_chunk_impl,
                [(self.pattern_spec, s, e, self.watch, self.bloom_path)
                 for s, e in bounds])
        return [h for sub in results for h in sub]


def _scan_chunk_impl(start: int, end: int, watch: set, bloom_path=None):
    """Sequential scan of [start,end); returns hit privkey hexes.

    `watch` is a set of 20-byte hash160 values (bytes); `bloom_path`
    optionally points to a BloomFilter file for huge watchlists. We compare
    the pubkey hash160 directly -- no base58 encoding on the hot path. The
    server re-derives the actual address(es) from any submitted privkey,
    so the worker never needs address encoding at all.
    """
    bloom = None
    if bloom_path:
        from .bloom import BloomFilter
        bloom = BloomFilter.open(bloom_path)
    hits = []
    t0 = time.time()
    done = 0
    for k in range(start, end):
        pub = PrivateKey(k.to_bytes(32, "big")).public_key
        h_c = hash160(pub.format(compressed=True))
        member = bloom.contains(h_c) if bloom else (h_c in watch)
        if not member:
            h_u = hash160(pub.format(compressed=False))
            member = bloom.contains(h_u) if bloom else (h_u in watch)
        if member:
            hits.append(f"{k:064x}")
        done += 1
        if done % 500_000 == 0:
            rate = done / (time.time() - t0)
            print(f"  pid{os.getpid()} {done:,}/{end-start:,} "
                  f"@ {rate:,.0f}/s", flush=True)
    return hits


def _pattern_chunk_impl(spec: dict, start: int, end: int,
                        watch: set, bloom_path):
    """Scan generator-index range [start,end); returns hit privkey hexes.

    Each index maps to one candidate privkey via patterns.build_generator.
    `watch` is a set of 20-byte hash160s; `bloom_path` optionally points to
    a BloomFilter file for huge watchlists (mutually exclusive with watch).
    """
    from .patterns import build_generator
    gen = build_generator(spec)
    bloom = None
    if bloom_path:
        from .bloom import BloomFilter
        bloom = BloomFilter.open(bloom_path)
    hits = []
    t0 = time.time()
    done = 0
    for i in range(start, end):
        priv = gen.candidate(i)
        if priv is None:
            continue
        pub = PrivateKey(priv.to_bytes(32, "big")).public_key
        h_c = hash160(pub.format(compressed=True))
        member = bloom.contains(h_c) if bloom else (h_c in watch)
        if not member:
            h_u = hash160(pub.format(compressed=False))
            member = bloom.contains(h_u) if bloom else (h_u in watch)
        if member:
            hits.append(f"{priv:064x}")
        done += 1
        if done % 500_000 == 0:
            rate = done / (time.time() - t0)
            print(f"  pid{os.getpid()} {done:,}/{end-start:,} "
                  f"@ {rate:,.0f}/s", flush=True)
    return hits


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA,
                               0x3D4233DD, 0x2A1462B3)):
            if (top >> i) & 1:
                chk ^= g
    return chk


def _bech32_hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + \
           [ord(c) & 31 for c in hrp]


def bech32_decode(addr: str):
    """BIP173 decode -> (witver, program_bytes) or None."""
    addr = addr.strip()
    if addr.lower() != addr and addr.upper() != addr:
        return None
    addr = addr.lower()
    pos = addr.rfind("1")
    if pos < 1 or pos + 7 > len(addr) or len(addr) > 90:
        return None
    hrp = addr[:pos]
    data = [(_BECH32_CHARSET.find(c) if c in _BECH32_CHARSET else -1)
            for c in addr[pos + 1:]]
    if -1 in data:
        return None
    if _bech32_polymod(_bech32_hrp_expand(hrp) + data) != 1:
        return None
    data = data[:-6]                      # strip checksum
    if not data:
        return None
    witver = data[0]
    if witver > 16:
        return None
    acc, bits = 0, 0
    program = []
    for v in data[1:]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            program.append((acc >> bits) & 0xFF)
            acc &= (1 << bits) - 1
    if bits >= 5 or ((acc << (8 - bits)) & 0xFF):
        return None                        # non-zero padding
    return witver, bytes(program)


def addr_to_hash160(addr: str):
    """Bitcoin address -> 20-byte key-hash the scanner can match, or None.

    P2PKH (1...): payload hash160 directly.
    P2WPKH (bc1q..., v0/20B): witness program IS hash160(compressed pub)
    -- identical bytes our GPU/CPU scan produces, so these are watched.
    P2SH (3...) and P2TR (bc1p...) can't be produced by a P2PKH scan --
    skipped (their 'hash' isn't a pubkey hash160 anyway)."""
    s = addr.strip()
    if s.lower().startswith("bc1"):
        dec = bech32_decode(s)
        if not dec:
            return None
        witver, prog = dec
        if witver == 0 and len(prog) == 20:
            return prog
        return None
    if any(ch not in _B58 for ch in s):
        return None
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    pad = len(s) - len(s.lstrip("1"))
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
    ap.add_argument("--source", default=None,
                    help="source name (pattern mode defaults to pat-<kind>)")
    ap.add_argument("--pattern", default=None,
                    choices=["mt32", "srand", "hex", "pass", "bip39mt",
                             "lcg", "xorshift", "java", "glibc",
                             "bip39weak", "mwc", "pad32", "bip39seq",
                             "bip39pass", "kdf", "dev", "file", "java64",
                             "dotnet", "drand", "ruby", "mt64", "splitmix",
                             "pcg", "lcg64", "dsha", "pin", "kb",
                             "mnemonic", "dates"],
                    help="low-entropy generator mode (seedscan)")
    ap.add_argument("--wordlist", default=None,
                    help="passphrase wordlist file (required for --pattern pass)")
    ap.add_argument("--t0", type=int, default=None,
                    help="srand window start, unix ts (default 2009-01-01)")
    ap.add_argument("--t1", type=int, default=None,
                    help="srand window end, unix ts (default 2016-01-01)")
    ap.add_argument("--bloom", default=None,
                    help="BloomFilter file for huge watchlists")
    ap.add_argument("--watchlist", default=None)
    ap.add_argument("--workers", type=int, default=1,
                    help="CPU worker processes (default 1, try 6)")
    ap.add_argument("--gpu", action="store_true",
                    help="use OpenCL GPU scanner (~0.7Mkeys/s on GTX 1050 Ti)")
    ap.add_argument("--max-units", type=int, default=None)
    args = ap.parse_args()

    host, port = args.pool.rsplit(":", 1)
    pattern_spec = None
    if args.pattern:
        pattern_spec = {"kind": args.pattern}
        if args.pattern in ("pass", "bip39pass", "kdf", "file", "dsha"):
            if not args.wordlist:
                ap.error(f"--pattern {args.pattern} requires "
                         "--wordlist FILE")
            pattern_spec["wordlist"] = args.wordlist
        if args.t0 is not None:
            pattern_spec["t0"] = args.t0
        if args.t1 is not None:
            pattern_spec["t1"] = args.t1
        if not args.source:
            if args.pattern in ("pass", "bip39pass", "kdf", "file"):
                base = os.path.splitext(os.path.basename(args.wordlist))[0]
                args.source = f"pat-{args.pattern}-{base}"
            else:
                args.source = f"pat-{args.pattern}"
    c = ScanClient(host, int(port), args.worker, args.source,
                   use_gpu=args.gpu, pattern_spec=pattern_spec,
                   bloom_path=args.bloom)
    if args.watchlist:
        c.watch = load_watch(args.watchlist)
        print(f"[worker] watchlist: {len(c.watch):,} hash160s")
    asyncio.run(c.run(args.max_units, workers=args.workers))


if __name__ == "__main__":
    main()
