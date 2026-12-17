#!/usr/bin/env python3
"""Web-pool worker: scrape keyspace-directory sites for private keys.

Joins the web pool (pool 5), gets page-range assignments, fetches each
page, extracts candidate private keys (WIF / 64-hex), and checks them:
  - against the local watchlist (hash160 of compressed+uncompressed
    pubkeys) -- free, always on
  - against Esplora balances when the source has "balance": true --
    finds keys that are unspent RIGHT NOW (the site's "with balance"
    lists are historical; balances change)

Hits are reported to the server, which re-derives addresses and
re-checks the balance itself -- workers can't fake hits.

Usage:
    python -m kpool.webworker --pool HOST:PORT \
        --worker YOUR_BTC_ADDR --watchlist watchlist.txt
    # balance-checking sources need no flag; it's per-source server-side
"""

import argparse
import asyncio
import hashlib
import json
import re
import time
import urllib.request

from .scanworker import addr_to_hash160, load_watch
from .scanserver import p2pkh_addresses
from . import crypto

try:
    from coincurve import PrivateKey
except ImportError:
    PrivateKey = None

N = crypto.N

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

_WIF_RE = re.compile(r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b")
_HEX_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{64})\b")
_UA = {"User-Agent": "Mozilla/5.0 (kpool webworker)"}


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + b


def wif_to_priv(wif: str):
    """WIF -> privkey int or None (mainnet, compressed or not)."""
    try:
        raw = b58decode(wif)
    except Exception:
        return None
    if len(raw) not in (37, 38):
        return None
    payload, ck = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != ck:
        return None
    if payload[0] != 0x80:
        return None
    d = int.from_bytes(payload[1:33], "big")
    if not (1 <= d < N):
        return None
    return d


def extract_keys(html: str):
    """-> set of privkey ints from a page (WIF + 64-hex candidates)."""
    out = set()
    for m in _WIF_RE.finditer(html):
        d = wif_to_priv(m.group(0))
        if d is not None:
            out.add(d)
    for m in _HEX_RE.finditer(html):
        try:
            d = int(m.group(1), 16)
            if 1 <= d < N:
                out.add(d)
        except ValueError:
            pass
    return out


def _fetch(url: str, timeout: int = 25) -> str:
    req = urllib.request.Request(url, headers=_UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")


class WebClient:
    def __init__(self, host, port, worker, watch=None, delay=0.3,
                 bal_delay=0.4, chunk=200):
        self.host, self.port = host, port
        self.worker = worker
        self.watch = watch or set()
        self.delay = delay
        self.bal_delay = bal_delay
        self.chunk = chunk
        self.reader = self.writer = None
        self._units = 0

    async def _send(self, obj):
        self.writer.write((json.dumps(obj) + "\n").encode())
        await self.writer.drain()

    async def _recv(self):
        # skip async hit_notice broadcasts so they can't desync the
        # request/response stream (same pattern as scanworker._recv_op)
        while True:
            line = await self.reader.readline()
            if not line:
                raise ConnectionError("server closed")
            msg = json.loads(line)
            if msg.get("op") == "hit_notice":
                print(f"[worker] HIT elsewhere: {msg.get('address')} "
                      f"({msg.get('amount_sats'):,} sats)")
                continue
            return msg

    async def connect(self):
        self.reader, self.writer = await asyncio.open_connection(
            self.host, self.port, limit=4 * 1024 * 1024)
        await self._send({"op": "hello", "worker": self.worker})
        r = await self._recv()
        if r.get("op") != "hello_ok":
            raise RuntimeError(f"hello failed: {r}")

    async def sources(self):
        await self._send({"op": "sources"})
        return (await self._recv()).get("items", [])

    def _watch_hit(self, d: int):
        """privkey int -> watchlist hash160 match?"""
        if not self.watch or PrivateKey is None:
            return False
        try:
            pk = PrivateKey(d.to_bytes(32, "big")).public_key
            for comp in (True, False):
                h = hash160(pk.format(compressed=comp))
                if h in self.watch:
                    return True
        except Exception:
            pass
        return False

    async def _report_hit(self, d: int):
        await self._send({"op": "hit",
                          "privkey_hex": f"{d:064x}"})
        r = await self._recv()
        if r.get("op") == "hit_result" and r.get("ok"):
            print(f"[worker] !!! HIT {r.get('address')} "
                  f"{r.get('amount_sats')} sats")
        return r

    async def _check_balance(self, d: int):
        """Esplora balance check on derived addrs (balance sources)."""
        from .esplora import address_balance
        loop = asyncio.get_event_loop()
        for a in p2pkh_addresses(d):
            try:
                bal = await loop.run_in_executor(
                    None, address_balance, a)
            except Exception:
                continue
            if bal > 0:
                await self._report_hit(d)
                return True
            await asyncio.sleep(self.bal_delay)
        return False

    async def run_unit(self, a):
        """Fetch pages [start,end), extract keys, check, unit_done.

        Failed page fetches are NOT reported -- only contiguous runs of
        successfully fetched pages are sent as unit_done, so timed-out
        pages stay unmarked and get reassigned instead of being silently
        skipped. If the site stops responding entirely the unit aborts
        early (8 consecutive failures) rather than burning the range.
        """
        tpl = a.get("page_url", "")
        balance = bool(a.get("balance"))
        n_keys = n_checked = 0
        seen = set()
        loop = asyncio.get_event_loop()
        # page -> count of NEW keys found (None = fetch failed)
        results = {}
        consec_fail = 0
        for page in range(int(a["start"]), int(a["end"])):
            url = tpl.replace("{page}", str(page))
            html = None
            for attempt in range(3):
                try:
                    html = await loop.run_in_executor(None, _fetch, url)
                    break
                except Exception as e:
                    if attempt == 2:
                        print(f"[worker] page {page}: fetch failed {e}")
                    await asyncio.sleep(1.5 * (attempt + 1))
            if html is None:
                results[page] = None
                consec_fail += 1
                if consec_fail >= 8:
                    print(f"[worker] {consec_fail} consecutive fetch "
                          f"failures -- aborting unit early")
                    break
                continue
            consec_fail = 0
            new = extract_keys(html) - seen
            seen.update(new)
            results[page] = len(new)
            n_keys += len(new)
            for d in new:
                n_checked += 1
                hit = self._watch_hit(d)
                if not hit and balance:
                    hit = await self._check_balance(d)
                if hit:
                    await self._report_hit(d)
                if self.delay:
                    await asyncio.sleep(self.delay)
        # contiguous successful segments only
        segments = []
        cur = None
        for page in sorted(results):
            r = results[page]
            if r is None:
                if cur:
                    segments.append(cur); cur = None
                continue
            if cur and cur[1] == page:
                cur = (cur[0], page + 1, cur[2] + r)
            else:
                if cur:
                    segments.append(cur)
                cur = (page, page + 1, r)
        if cur:
            segments.append(cur)
        credited = 0
        for s, e, k in segments:
            await self._send({"op": "unit_done", "source": a["source"],
                              "start": s, "end": e, "keys": k,
                              "checked": k})
            resp = await self._recv()
            if resp.get("op") == "credited":
                credited += resp.get("units") or 0
        return n_keys, {"units": credited}

    async def run(self, max_units=None):
        while max_units is None or self._units < max_units:
            try:
                await self.connect()
            except Exception as e:
                print(f"[worker] connect failed: {e} -- retrying in 10s")
                await asyncio.sleep(10)
                continue
            try:
                await self._run_loop(max_units)
                return
            except (ConnectionError, asyncio.IncompleteReadError,
                    BrokenPipeError, ConnectionResetError) as e:
                print(f"[worker] connection lost ({e}) -- reconnecting")
                self.source = None
                await asyncio.sleep(3)

    async def _run_loop(self, max_units):
        src = getattr(self, "source", None)
        while max_units is None or self._units < max_units:
            if not src:
                items = await self.sources()
                live = [i for i in items
                        if i.get("enabled") and i.get("pct", 100) < 100]
                if not live:
                    print("[worker] no enabled sources with coverage left")
                    return
                src = min(live, key=lambda i: i["pct"])["name"]
            await self._send({"op": "work", "source": src})
            a = await self._recv()
            op = a.get("op")
            if op == "exhausted":
                if a.get("disabled"):
                    print(f"[worker] {src} disabled -- exiting")
                    return
                print(f"[worker] {src} exhausted -- re-electing")
                src = None
                continue
            if op != "assignment":
                print(f"[worker] unexpected: {a}")
                return
            t0 = time.time()
            n_keys, credit = await self.run_unit(a)
            self._units += 1
            print(f"[worker] unit {self._units}: {n_keys} keys "
                  f"({time.time()-t0:.0f}s) "
                  f"credited={credit.get('units')}")
            self.source = src
            src = src   # stay pinned


async def _main(args):
    watch = load_watch(args.watchlist) if args.watchlist else set()
    c = WebClient(args.pool.rsplit(":", 1)[0],
                  int(args.pool.rsplit(":", 1)[1]),
                  args.worker, watch=watch, delay=args.delay,
                  bal_delay=args.bal_delay)
    c.source = args.source
    await c.run(max_units=args.max_units)


def main():
    ap = argparse.ArgumentParser(prog="kpool-webworker")
    ap.add_argument("--pool", required=True, help="host:port")
    ap.add_argument("--worker", required=True, help="BTC payout address")
    ap.add_argument("--watchlist", default=None,
                    help="watchlist.txt (hash160 file)")
    ap.add_argument("--delay", type=float, default=0.3,
                    help="seconds between keys")
    ap.add_argument("--bal-delay", type=float, default=0.4,
                    help="seconds between balance API calls")
    ap.add_argument("--source", default=None,
                    help="web source (default: auto-join least covered)")
    ap.add_argument("--max-units", type=int, default=None)
    args = ap.parse_args()
    asyncio.run(_main(args))


if __name__ == "__main__":
    main()
