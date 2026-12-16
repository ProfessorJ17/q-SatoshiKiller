"""JLP pool server (asyncio).

Speaks the collider wire protocol: AUTH -> AUTH_OK -> WORK_REQ/WORK_ASN ->
DP_BATCH_V2/V3 -> DP_ACK, plus STATS_RSP pushes, PING/PONG, SOLUTION push,
MAINTENANCE. TLS is optional via --tls-cert/--tls-key.

Anti-cheat implemented: AUTH timestamp skew + nonce replay window,
work_id binding, per-(worker,work_id) sequence window, per-DP type must
match assigned kangaroo side, dp_bits sanity, invalid-DP rate limiting
with escalating IP bans (reference defaults from JLP-PROTOCOL.md section 8).
"""

import asyncio
import secrets
import time
from collections import defaultdict, deque

from . import jlp


class Connection:
    __slots__ = ("reader", "writer", "worker", "authed", "version",
                 "current_work_id", "last_activity", "peer", "puzzle_n")

    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.worker = None
        self.authed = False
        self.version = 0
        self.current_work_id = None
        self.last_activity = time.time()
        self.peer = writer.get_extra_info("peername")
        self.puzzle_n = None   # chosen on first WORK_REQ (sticky)

    async def send(self, mtype: int, payload: bytes = b""):
        flags = min(self.version or jlp.PROTOCOL_VERSION, jlp.PROTOCOL_VERSION)
        self.writer.write(jlp.pack_header(mtype, payload, flags=flags))
        await self.writer.drain()


class PoolServer:
    def __init__(self, puzzle: dict, assigner, dpstore, ledger,
                 dp_bits: int = 24, maintenance: bool = False,
                 stats_interval: float = 30.0,
                 pools: dict | None = None, default_puzzle: int | None = None,
                 controls=None):
        # pools: {puzzle_n: {"puzzle","assigner","dpstore"}} for multi-puzzle
        # serving; workers pick a puzzle via the WORK_REQ payload (ASCII
        # puzzle number, empty = default). Single-puzzle callers pass just
        # (puzzle, assigner, dpstore) as before.
        if pools is None:
            pools = {puzzle["n"]: {"puzzle": puzzle, "assigner": assigner,
                                   "dpstore": dpstore}}
        self._pools = pools
        self.controls = controls
        self.default_puzzle = default_puzzle or puzzle["n"]
        self.puzzle = puzzle
        self.assigner = assigner
        self.dpstore = dpstore
        self.ledger = ledger
        self.dp_bits = dp_bits
        self.maintenance = maintenance
        self.stats_interval = stats_interval
        self.started = time.time()
        self._conns = set()
        self._seen_nonces = deque(maxlen=100_000)
        self._nonce_set = set()
        self._invalid = defaultdict(lambda: deque())   # ip -> timestamps
        self._bans = {}                                 # ip -> until_ts
        self._server = None

    # -- lifecycle ------------------------------------------------------------

    async def start(self, host: str, port: int,
                    tls_cert: str | None = None, tls_key: str | None = None):
        if tls_cert and tls_key:
            import ssl
            ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            ctx.load_cert_chain(tls_cert, tls_key)
            self._server = await asyncio.start_server(
                self._handle, host, port, ssl=ctx)
        else:
            self._server = await asyncio.start_server(self._handle, host, port)
        asyncio.create_task(self._stats_pump())
        return self._server

    async def _stats_pump(self):
        while True:
            await asyncio.sleep(self.stats_interval)
            await self._push_stats_to_all()

    # -- connection handler -----------------------------------------------------

    async def _handle(self, reader, writer):
        conn = Connection(reader, writer)
        ip = conn.peer[0] if conn.peer else "?"
        if ip in self._bans and self._bans[ip] > time.time():
            writer.close()
            await writer.wait_closed()
            return
        self._conns.add(conn)
        try:
            await self._loop(conn, ip)
        except (asyncio.IncompleteReadError, ConnectionResetError,
                BrokenPipeError):
            pass
        except Exception as e:  # keep server alive on per-conn bugs
            print(f"[conn {ip}] error: {e!r}")
        finally:
            self._conns.discard(conn)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _loop(self, conn: Connection, ip: str):
        while True:
            header = await conn.reader.readexactly(8)
            mtype, flags, size = jlp.unpack_header(header)
            if size > jlp.MAX_MESSAGE_SIZE:
                await self._send_error(conn, 0x04)
                return
            payload = await conn.reader.readexactly(size) if size else b""
            conn.last_activity = time.time()
            conn.version = flags or conn.version
            await self._dispatch(conn, ip, mtype, payload)

    # -- dispatch -----------------------------------------------------------------

    async def _dispatch(self, conn: Connection, ip: str, mtype: int, payload: bytes):
        if mtype == jlp.AUTH:
            await self._auth(conn, ip, payload)
            return
        if not conn.authed:
            await self._infraction(conn, ip, "pre-auth frame")
            return
        if mtype == jlp.WORK_REQ:
            await self._work_req(conn, payload)
        elif mtype == jlp.DP_BATCH_V2:
            await self._dp_batch(conn, payload, v3=False)
        elif mtype == jlp.DP_BATCH_V3:
            await self._dp_batch(conn, payload, v3=True)
        elif mtype == jlp.DP_SUBMIT_V2:
            await self._dp_batch(conn, jlp.pack_header(0, b"") and
                                 (0).to_bytes(4, "little") + payload, v3=False)
        elif mtype == jlp.DP_SUBMIT_V3:
            await self._dp_batch(conn, (0).to_bytes(4, "little") + payload, v3=True)
        elif mtype == jlp.STATS_REQ:
            await self._send_stats(conn)
        elif mtype == jlp.PING:
            await conn.send(jlp.PONG)
        elif mtype == jlp.CHALLENGE_RSP:
            pass  # checkpoint verifier not enabled
        else:
            await self._send_error(conn, 0x05)  # unsupported type

    # -- AUTH ---------------------------------------------------------------------

    async def _auth(self, conn: Connection, ip: str, payload: bytes):
        if len(payload) != 120:
            await conn.send(jlp.AUTH_FAIL, b"bad auth payload")
            return
        try:
            auth = jlp.unpack_auth_v2(payload)
        except Exception:
            await conn.send(jlp.AUTH_FAIL, b"malformed auth")
            return
        # version floor: flags already in conn.version; require >=3
        if (conn.version or 0) < jlp.MIN_CLIENT_VERSION:
            await conn.send(jlp.AUTH_FAIL, b"UPGRADE_REQUIRED: protocol >=3")
            return
        # clock skew
        skew = abs(time.time() * 1000 - auth["timestamp_ms"]) / 1000.0
        if skew > 30:
            await conn.send(jlp.AUTH_FAIL, b"clock skew")
            return
        # nonce replay
        if auth["nonce"] in self._nonce_set:
            await conn.send(jlp.AUTH_FAIL, b"nonce reuse")
            return
        self._nonce_set.add(auth["nonce"])
        # optional shared password
        if self.maintenance:
            if conn.version >= 4:
                await conn.send(jlp.AUTH_OK, jlp.pack_auth_ok())
                await conn.send(jlp.MAINTENANCE,
                                jlp.pack_maintenance(1, 60, "pool maintenance"))
            else:
                await conn.send(jlp.AUTH_FAIL, b"pool maintenance")
            return
        worker = auth["worker_name"]
        if not worker:
            await conn.send(jlp.AUTH_FAIL, b"empty worker name")
            return
        conn.worker = worker
        conn.authed = True
        if conn.version >= 4:
            await conn.send(jlp.AUTH_OK, jlp.pack_auth_ok())
        else:
            await conn.send(jlp.AUTH_OK)
        self.ledger.register_worker("kangaroo", worker)
        print(f"[auth] {worker} from {ip} (v{conn.version})")

    # -- WORK -----------------------------------------------------------------------

    def _pool_for(self, conn: Connection):
        n = conn.puzzle_n or self.default_puzzle
        return n, self._pools[n]

    _status_cache = None

    def _auto_default(self) -> int:
        """Lowest UNSOLVED pubkey puzzle -- workers without --puzzle
        follow the easiest remaining target instead of a static pin.
        status_map is file-backed and static, so cache it."""
        try:
            if self._status_cache is None:
                from .puzzles import status_map
                self._status_cache = status_map()
            sm = self._status_cache
            cands = [n for n in self._pools
                     if not (self.controls
                             and not self.controls.enabled("kangaroo", n))]
            unsolved = [n for n in cands if sm.get(n) != "SOLVED"]
            return min(unsolved or cands or list(self._pools))
        except Exception:
            return self.default_puzzle

    async def _work_req(self, conn: Connection, payload: bytes = b""):
        # Optional puzzle selector: ASCII puzzle number in the WORK_REQ
        # payload (empty payload = default/first-choice puzzle). The
        # choice is sticky per connection -- reconnect to switch.
        if conn.puzzle_n is None:
            sel = None
            try:
                txt = payload.decode("ascii", "ignore").strip()
                if txt:
                    sel = int(txt)
            except Exception:
                sel = None
            if sel in self._pools:
                conn.puzzle_n = sel
            else:
                conn.puzzle_n = self._auto_default()
        n, pool = self._pool_for(conn)
        if self.controls and not self.controls.enabled("kangaroo", n):
            # puzzle disabled via admin controls -- reject new work. The
            # worker's in-flight window is unaffected; it only stops getting
            # NEW assignments. MSG_ERROR 0x06 + close: the client logs the
            # error and its reconnect loop will retry (and be refused again).
            print(f"[work] {conn.worker} refused: kangaroo#{n} disabled")
            await self._send_error(conn, 0x06)
            try:
                conn.writer.close()
            except Exception:
                pass
            return
        try:
            a = pool["assigner"].assign(conn.worker)
        except Exception as e:
            await self._send_error(conn, 0x01)
            print(f"[work] assign failed: {e!r}")
            return
        conn.current_work_id = a["work_id"]
        rec = a.pop("_record")
        payload = jlp.pack_work_assignment(
            pool["puzzle"]["pubkey"], a["range_start"], a["range_end"],
            a["dp_bits"], a["work_id"], a["kangaroo_type"],
            a["start_offset_a"], a["start_offset_b"])
        # stash provenance on the record for collision recovery
        rec["pubkey"] = pool["puzzle"]["pubkey"]
        await conn.send(jlp.WORK_ASN, payload)
        print(f"[work] {conn.worker} -> puzzle#{n} work_id={a['work_id']} "
              f"type={'TAME' if a['kangaroo_type']==1 else 'WILD'} "
              f"chunk={rec['chunk_index']} win=[{a['start_offset_a']},{a['start_offset_b']})")

    # -- DP ingestion -----------------------------------------------------------------

    async def _dp_batch(self, conn: Connection, payload: bytes, v3: bool):
        try:
            dps = jlp.iter_dp_batch(payload, v3)
        except Exception:
            await self._infraction(conn, conn.peer[0] if conn.peer else "?",
                                   "malformed dp batch")
            return
        _, pool = self._pool_for(conn)
        accepted, solution = pool["dpstore"].ingest(
            conn.worker, dps, conn.current_work_id)
        # credit ledger in bulk, under this puzzle's pool name so reward
        # shares stay per-puzzle
        if accepted:
            self.ledger.credit(f"kangaroo-{conn.puzzle_n or self.default_puzzle}",
                               conn.worker, accepted)
        await conn.send(jlp.DP_ACK, jlp.pack_dp_ack(accepted))
        if solution is not None:
            await self._announce_solution(conn, solution)

    async def _announce_solution(self, conn: Connection, privkey_int: int):
        priv_hex = f"{privkey_int:064x}"
        n = conn.puzzle_n or self.default_puzzle
        sol_id = self.ledger.record_solution(
            n, priv_hex, conn.current_work_id or 0,
            pool=f"kangaroo-{n}")
        print(f"\n*** SOLUTION puzzle #{self.puzzle['n']}: {priv_hex} "
              f"(ledger id {sol_id}) ***\n")
        payload = jlp.pack_solution(priv_hex, conn.current_work_id or 0)
        for c in list(self._conns):
            try:
                await c.send(jlp.SOLUTION, payload)
            except Exception:
                pass

    # -- stats / errors / bans ---------------------------------------------------------

    async def _send_stats(self, conn: Connection):
        uptime = int(time.time() - self.started)
        _, pool = self._pool_for(conn)
        s = pool["dpstore"].stats(conn.worker or "", uptime)
        await conn.send(jlp.STATS_RSP, jlp.pack_pool_stats(
            s["total_dps"], s["total_workers"], s["active_workers"],
            s["dps_per_second"], s["your_share"], s["your_dps"],
            s["uptime_seconds"]))

    async def _push_stats_to_all(self):
        for c in list(self._conns):
            if c.authed:
                try:
                    await self._send_stats(c)
                except Exception:
                    pass

    async def _send_error(self, conn: Connection, code: int):
        try:
            await conn.send(jlp.MSG_ERROR, bytes([code]))
        except Exception:
            pass

    async def _infraction(self, conn: Connection, ip: str, why: str):
        now = time.time()
        dq = self._invalid[ip]
        dq.append(now)
        while dq and now - dq[0] > 3600:
            dq.popleft()
        count = len(dq)
        print(f"[ban-watch] {ip}: {count} infractions ({why})")
        if count >= 100:
            # escalating ban: 1h,6h,1d,7d,perm per 30-day window (simplified:
            # ban duration grows with count beyond threshold)
            durations = [3600, 21600, 86400, 604800, 31_536_000]
            dur = durations[min(count // 100, len(durations) - 1)]
            self._bans[ip] = now + dur
            print(f"[ban] {ip} banned for {dur}s")
            try:
                conn.writer.close()
            except Exception:
                pass
