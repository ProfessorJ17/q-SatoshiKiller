"""Sequential/weak-key scan pool server (JSON-lines over TCP).

Protocol (one JSON object per line, UTF-8):

  -> {"op":"hello","worker":"<payout-address-or-id>"}
  <- {"op":"hello_ok"}
  -> {"op":"sources"}
  <- {"op":"sources","items":[{name,url,keys_scanned,keys_total,pct}]}
  -> {"op":"work","source":"seq-low"}
  <- {"op":"assignment","source","start","end","keys":N}
     or {"op":"exhausted","source":...}
  -> {"op":"unit_done","start":N,"end":M}        # worker finished a unit
  <- {"op":"credited","units":K}
  -> {"op":"hit","privkey_hex":"<64 hex>"}      # candidate unspent key
  <- {"op":"hit_result","ok":bool,"address","amount_sats"}
       -- the privkey is NEVER echoed back or broadcast
  -> {"op":"stats"}  <- {"op":"stats", ...share...}
  -> {"op":"ping"}   <- {"op":"pong"}

Scanned areas are persisted in the ledger (scanned_ranges) and loaded into
memory at startup -- a range is never assigned twice, across restarts.

Hit validation is server-side: the worker sends ONLY the privkey; the
server derives both compressed and uncompressed P2PKH addresses and checks
balances itself. A worker cannot fake a hit (address is derived, not
claimed) and cannot see other workers' keys.
"""

import asyncio
import hashlib
import json
import time

from . import crypto
from .sources import SourceRegistry

# ---- address derivation (no external deps) ---------------------------------

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58check(payload: bytes) -> str:
    b = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    pad = 0
    for c in b:
        if c == 0:
            pad += 1
        else:
            break
    return "1" * pad + out


def hash160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def p2pkh_addresses(privkey_int: int):
    """Both compressed and uncompressed P2PKH addresses for a privkey."""
    from coincurve import PrivateKey
    pk = PrivateKey((privkey_int % crypto.N).to_bytes(32, "big")).public_key
    addrs = []
    for fmt in (pk.format(compressed=True), pk.format(compressed=False)):
        addrs.append(_b58check(b"\x00" + hash160(fmt)))
    return addrs


# ---- server -----------------------------------------------------------------

class ScanWorker:
    __slots__ = ("reader", "writer", "name", "last", "last_source")

    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.name = None
        self.last = time.time()
        self.last_source = None

    async def send(self, obj: dict):
        self.writer.write((json.dumps(obj) + "\n").encode())
        await self.writer.drain()


class ScanPoolServer:
    def __init__(self, ledger, sources: SourceRegistry,
                 unit_keys: int = 1 << 20, balance_fn=None,
                 on_hit=None, pool_name: str = "scan",
                 controls=None):
        self.ledger = ledger
        self.sources = sources
        self.pool_name = pool_name
        self.controls = controls
        self.unit_keys = unit_keys
        self.balance_fn = balance_fn or self._default_balance
        self.on_hit = on_hit or (lambda *a: None)
        self._conns = set()
        self._cursors = {}          # source -> rotating offset
        self._server = None
        # scanned intervals in memory: source -> sorted [(a,b)]
        self._scanned = {}
        for name in sources.names():
            self._scanned[name] = sorted(self.ledger.scanned_ranges(name))
        # phase: when set (controls.meta[pool_name]), ONLY this source is
        # assigned -- the pool works one target at a time and auto-advances
        # to the next enabled source on a hit or when the phase source is
        # disabled/exhausted-of-enablement.
        self.phase_source = None
        if controls:
            cand = controls.meta(pool_name)
            if cand in sources.sources and controls.enabled(pool_name, cand):
                self.phase_source = cand

    @staticmethod
    def _default_balance(address: str) -> int:
        from .esplora import address_balance
        return address_balance(address)

    async def start(self, host="0.0.0.0", port=17410):
        self._server = await asyncio.start_server(self._handle, host, port)
        return self._server

    # -- connection loop ---------------------------------------------------------

    async def _handle(self, reader, writer):
        w = ScanWorker(reader, writer)
        self._conns.add(w)
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                w.last = time.time()
                try:
                    msg = json.loads(line)
                except Exception:
                    await w.send({"op": "error", "why": "bad json"})
                    continue
                await self._dispatch(w, msg)
        except (asyncio.IncompleteReadError, ConnectionResetError,
                BrokenPipeError):
            pass
        finally:
            self._conns.discard(w)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _dispatch(self, w: ScanWorker, msg: dict):
        op = msg.get("op")
        if op == "hello":
            name = str(msg.get("worker", "")).strip()
            if not name:
                await w.send({"op": "error", "why": "empty worker"})
                return
            w.name = name
            self.ledger.register_worker(self.pool_name, name)
            await w.send({"op": "hello_ok", "worker": name})
        elif w.name is None:
            await w.send({"op": "error", "why": "auth first"})
        elif op == "sources":
            await w.send({"op": "sources", "items": self._source_status()})
        elif op == "work":
            await self._assign(w, msg.get("source", ""))
        elif op == "unit_done":
            await self._unit_done(w, msg)
        elif op == "hit":
            await self._hit(w, msg)
        elif op == "stats":
            row = next((r for r in self.ledger.leaderboard(self.pool_name, 1000)
                        if r["worker"] == w.name), None)
            await w.send({"op": "stats", **(row or {"worker": w.name,
                                                   "units": 0, "share": 0})})
        elif op == "ping":
            await w.send({"op": "pong"})
        else:
            await w.send({"op": "error", "why": f"unknown op {op}"})

    # -- phase management -------------------------------------------------------

    def _sort_key(self, name: str):
        # pz-<n> sorts numerically (pool 3); everything else sorts by
        # ascending space size so phases burn through quick sources
        # first, ties broken by name for determinism.
        if name.startswith("pz-") and name[3:].isdigit():
            return (0, int(name[3:]), name)
        return (1, self.sources.total_keys(name), name)

    def _enabled_ordered(self):
        return sorted((n for n in self.sources.names()
                       if not self.controls
                       or self.controls.enabled(self.pool_name, n)),
                      key=self._sort_key)

    def _set_phase(self, name):
        self.phase_source = name
        if self.controls:
            self.controls.set_meta(self.pool_name, name)

    def _ensure_phase(self):
        """Sync with persisted meta (admin may change the phase while the
        server is running), then repair if the phase source vanished or
        was disabled -- advance to the next enabled source or clear."""
        if self.controls:
            meta = self.controls.meta(self.pool_name)
            if meta != self.phase_source:
                self.phase_source = meta
        if not self.phase_source:
            return
        if (self.phase_source in self.sources.sources
                and (not self.controls
                     or self.controls.enabled(self.pool_name,
                                              self.phase_source))):
            return
        enabled = self._enabled_ordered()
        if not enabled:
            self._set_phase(None)
            return
        # next enabled after the old phase in sort order, wrapping
        keys = [self._sort_key(n) for n in enabled]
        old = self._sort_key(self.phase_source)
        nxt = enabled[0]
        for n, k in zip(enabled, keys):
            if k > old:
                nxt = n
                break
        self._set_phase(nxt)
        print(f"[phase] {self.pool_name}: -> {nxt}")

    def _advance_phase(self):
        """Called on a hit: move to the next enabled source after the one
        that just produced the hit."""
        if not self.phase_source:
            return
        enabled = self._enabled_ordered()
        if len(enabled) <= 1:
            return
        keys = [self._sort_key(n) for n in enabled]
        try:
            idx = keys.index(self._sort_key(self.phase_source))
        except ValueError:
            idx = -1
        nxt = enabled[(idx + 1) % len(enabled)]
        if nxt != self.phase_source:
            self._set_phase(nxt)
            print(f"[phase] {self.pool_name}: hit -> advance to {nxt}")

    # -- work assignment -----------------------------------------------------------

    def _archive_if_done(self, name: str):
        """A source with no remaining gap is permanently finished -- mark
        it disabled in controls so it stops being offered/assigned and
        shows as off in the dashboard. scanned_ranges already prevents
        double-scanning; this is bookkeeping, not coverage."""
        if not self.controls or not self.controls.enabled(self.pool_name, name):
            return
        done, total = self.sources.coverage(name, self._scanned.get(name, []))
        if total and done >= total:
            self.controls.set(self.pool_name, name, False)
            print(f"[archive] {self.pool_name}:{name} fully scanned "
                  f"({done:,}/{total:,})")

    def _source_status(self):
        # archive fully-scanned sources first so enabled/active flags
        # below reflect the post-archive state (and phase can advance)
        for name in self.sources.names():
            self._archive_if_done(name)
        self._ensure_phase()
        out = []
        for name in self.sources.names():
            scanned = self._scanned.get(name, [])
            done, total = self.sources.coverage(name, scanned)
            out.append({"name": name,
                        "url": self.sources.sources[name]["url"],
                        "keys_scanned": done, "keys_total": total,
                        "pct": (done / total * 100) if total else 0.0,
                        "enabled": (self.controls.enabled(self.pool_name, name)
                                    if self.controls else True),
                        "active": (self.phase_source == name)})
        return out

    async def _assign(self, w: ScanWorker, source: str):
        if source not in self.sources.sources:
            await w.send({"op": "error", "why": "unknown source"})
            return
        if self.controls and not self.controls.enabled(self.pool_name, source):
            # disabled via admin controls -- report as exhausted so patched
            # workers exit cleanly; unpatched literal workers may roam
            # (patched ones check the "disabled" flag and stay pinned)
            await w.send({"op": "exhausted", "source": source,
                          "disabled": True})
            return
        self._ensure_phase()
        if self.phase_source and source != self.phase_source:
            # phase mode: only the current target is served. Plain
            # "exhausted" (no disabled flag) so patched workers follow the
            # phase to the "active" source instead of exiting.
            await w.send({"op": "exhausted", "source": source})
            return
        cur = self._cursors.get(source, 0)
        self._cursors[source] = cur + self.unit_keys
        gap = self.sources.next_assignment(
            source, self._scanned.get(source, []), self.unit_keys, cursor=cur)
        if gap is None:
            self._archive_if_done(source)
            await w.send({"op": "exhausted", "source": source})
            return
        start, end = gap
        w.last_source = source
        await w.send({"op": "assignment", "source": source,
                      "start": str(start), "end": str(end),
                      "keys": end - start})

    def _unit_pool(self, src):
        """Credit/hit pool for a unit. On the puzzle-sweep pool each
        pz-<n> source is its own leaderboard pool so every puzzle has
        an independent board and reward period. Other pools unchanged."""
        if self.pool_name == "puzzle" and src and src.startswith("pz-"):
            return src
        return self.pool_name

    async def _unit_done(self, w: ScanWorker, msg: dict):
        try:
            start = int(msg["start"]); end = int(msg["end"])
        except Exception:
            await w.send({"op": "error", "why": "bad unit_done"})
            return
        # sanity: within some known source and reasonable size
        if end <= start or (end - start) > self.unit_keys * 4:
            await w.send({"op": "error", "why": "bad range"})
            return
        # Which source does this unit belong to? Pattern sources all use
        # overlapping [0, N) index spaces, so containment alone is
        # ambiguous -- trust the explicit source, then the worker's last
        # assignment, and only then fall back to range containment.
        src = msg.get("source") or w.last_source
        units = end - start
        self.ledger.credit(self._unit_pool(src), w.name, units)
        marked = False
        if src in self.sources.sources:
            if any(a <= start and end <= b
                   for a, b in self.sources.sources[src]["ranges"]):
                self.ledger.mark_scanned(src, start, end, w.name)
                self._scanned.setdefault(src, []).append((start, end))
                self._scanned[src].sort()
                marked = True
        if not marked:
            for name in self.sources.names():
                if any(a <= start and end <= b
                       for a, b in self.sources.sources[name]["ranges"]):
                    self.ledger.mark_scanned(name, start, end, w.name)
                    self._scanned.setdefault(name, []).append((start, end))
                    self._scanned[name].sort()
                    break
        await w.send({"op": "credited", "units": units})

    # -- hits -----------------------------------------------------------------------

    async def _hit(self, w: ScanWorker, msg: dict):
        try:
            priv = int(msg["privkey_hex"], 16)
        except Exception:
            await w.send({"op": "hit_result", "ok": False,
                          "why": "bad privkey"})
            return
        if not (1 <= priv < crypto.N):
            await w.send({"op": "hit_result", "ok": False,
                          "why": "privkey out of range"})
            return
        priv_hex = f"{priv:064x}"
        if self.ledger.privkey_recorded(priv_hex):
            # resubmitting a known key would fake extra hits and reset
            # the reward period -- reject duplicates outright.
            await w.send({"op": "hit_result", "ok": False,
                          "why": "already recorded"})
            return
        # server derives addresses -- worker cannot lie about the address
        addrs = p2pkh_addresses(priv)
        best_addr, best_bal = None, 0
        for a in addrs:
            try:
                bal = await asyncio.get_event_loop().run_in_executor(
                    None, self.balance_fn, a)
            except Exception:
                continue
            if bal > best_bal:
                best_addr, best_bal = a, bal
        if not best_addr or best_bal <= 0:
            # not actually unspent -- still credit a small amount? No:
            # hits must be real or the ledger is gameable.
            await w.send({"op": "hit_result", "ok": False,
                          "why": "no unspent balance"})
            return
        hit_pool = self._unit_pool(msg.get("source") or w.last_source)
        hid = self.ledger.record_hit(
            hit_pool, f"key:{priv_hex[:16]}...", priv_hex,
            best_addr, best_bal, source=w.name)
        self._advance_phase()
        self.on_hit(priv_hex, best_addr, best_bal, hid)
        # notify all connected workers that a hit occurred (no key!)
        for c in list(self._conns):
            if c.name and c.name != w.name:
                try:
                    await c.send({"op": "hit_notice",
                                  "address": best_addr,
                                  "amount_sats": best_bal})
                except Exception:
                    pass
        await w.send({"op": "hit_result", "ok": True,
                      "address": best_addr, "amount_sats": best_bal})
