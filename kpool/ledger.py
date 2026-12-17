"""Contribution ledger v2 — multi-pool.

Pools:
  "kangaroo"  — JLP pool, credit unit = accepted DPs per worker (BTC addr)
  "scan"      — sequential/weak-key scanner pool, credit unit = keys scanned
                (reported progress) + hit bonuses

Reward rule (user spec): when a hit lands, ONLY workers active since the
previous hit in that pool share the next hit's cut. Implemented with a
per-worker `period_units` counter that is zeroed for the whole pool on
each recorded hit; hit shares = period_units among workers whose
last_seen is after the previous hit timestamp.

Backends: SqliteLedger (default) / FirestoreLedger (optional).
Private keys live ONLY in `found_keys`/`solutions` — never returned by
leaderboard/stats; admin reveal is token-gated and audit-logged.
"""

import json
import os
import sqlite3
import threading
import time
from collections import defaultdict

SCHEMA = """
CREATE TABLE IF NOT EXISTS workers(
    pool TEXT NOT NULL,
    worker TEXT NOT NULL,
    units INTEGER NOT NULL DEFAULT 0,
    period_units INTEGER NOT NULL DEFAULT 0,
    hits INTEGER NOT NULL DEFAULT 0,
    first_seen REAL, last_seen REAL,
    PRIMARY KEY(pool, worker));
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, pool TEXT, worker TEXT, kind TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS hits(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, pool TEXT, target TEXT,
    privkey TEXT, address TEXT, amount_sats INTEGER,
    eligible TEXT, revealed INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS found_keys(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, pool TEXT, privkey TEXT, address TEXT,
    amount_sats INTEGER, source TEXT, revealed INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS scanned_ranges(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT, start_k TEXT, end_k TEXT,   -- decimal strings, [start,end)
    worker TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS nonce_sigs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pubkey TEXT NOT NULL, r TEXT NOT NULL, s TEXT NOT NULL, z TEXT,
    txid TEXT, vin INTEGER, addr TEXT, worker TEXT, ts REAL,
    UNIQUE(pubkey, r, s, txid, vin));
CREATE INDEX IF NOT EXISTS idx_nonce_pub_r ON nonce_sigs(pubkey, r);
CREATE INDEX IF NOT EXISTS idx_nonce_pubkey ON nonce_sigs(pubkey);
CREATE TABLE IF NOT EXISTS nonce_hnp(
    pubkey TEXT PRIMARY KEY, worker TEXT, ts REAL, privkey TEXT);
CREATE TABLE IF NOT EXISTS nonce_pub_counts(
    pubkey TEXT PRIMARY KEY, n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS nonce_meta(k TEXT PRIMARY KEY, v TEXT);
"""

POOLS = ("kangaroo", "scan", "puzzle", "nonce", "hnp")


class SqliteLedger:
    def __init__(self, path: str = "ledger.db"):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.executescript(SCHEMA)
        self._migrate()
        self._db.commit()

    def _migrate(self):
        # v1 -> v2: old tables lacked `pool`; dev-stage, just rebuild if the
        # old shape is detected.
        try:
            cols = [r[1] for r in self._db.execute(
                "PRAGMA table_info(workers)").fetchall()]
            if cols and "pool" not in cols:
                self._db.executescript("""
                    ALTER TABLE workers RENAME TO workers_v1;
                    DROP TABLE IF EXISTS events_v1;
                """)
                # events/solutions/hits may also be v1-shaped; simplest is a
                # full reset of legacy tables (pre-release data only).
                for t in ("events", "solutions", "workers_v1"):
                    self._db.execute(f"DROP TABLE IF EXISTS {t}")
                self._db.executescript(SCHEMA)
        except sqlite3.OperationalError:
            pass

    # -- credit ---------------------------------------------------------------

    def credit(self, pool: str, worker: str, units: int):
        now = time.time()
        with self._lock:
            self._db.execute(
                "INSERT INTO workers(pool,worker,units,period_units,"
                "first_seen,last_seen) VALUES(?,?,?, ?,?,?) "
                "ON CONFLICT(pool,worker) DO UPDATE SET "
                "units=units+?, period_units=period_units+?, last_seen=?",
                (pool, worker, units, units, now, now, units, units, now))
            self._db.commit()

    # backwards-compat shim used by server.py v1 call sites
    def credit_dps(self, worker: str, dps: int):
        self.credit("kangaroo", worker, dps)

    def register_worker(self, pool: str, worker: str,
                        email: str | None = None):
        self.event(pool, worker, "register", email or "")

    def event(self, pool: str, worker: str, kind: str, detail: str = ""):
        with self._lock:
            self._db.execute(
                "INSERT INTO events(ts,pool,worker,kind,detail) VALUES(?,?,?,?,?)",
                (time.time(), pool, worker, kind, detail))
            self._db.commit()

    # -- hits -------------------------------------------------------------------

    def _prev_hit_ts(self, pool: str):
        row = self._db.execute(
            "SELECT MAX(ts) FROM hits WHERE pool=?", (pool,)).fetchone()
        return row[0] if row and row[0] else 0.0

    def record_hit(self, pool: str, target: str, privkey: str,
                   address: str, amount_sats: int,
                   source: str = "") -> int:
        """Record a found key and snapshot the eligible-worker shares.

        Eligible = workers in this pool with last_seen AFTER the previous
        hit (i.e. active during the period that produced this hit).
        Shares are proportional to period_units (work done since last hit).
        Afterwards period_units is zeroed for the whole pool so the next
        hit only counts work done after THIS hit.
        """
        now = time.time()
        prev_ts = self._prev_hit_ts(pool)
        with self._lock:
            # eligible = workers who did work in the current period.
            # period_units is zeroed for the whole pool at every hit, so
            # period_units > 0  <=>  active since the previous hit.
            rows = self._db.execute(
                "SELECT worker, period_units FROM workers "
                "WHERE pool=? AND period_units > 0",
                (pool,)).fetchall()
            total = sum(u for _, u in rows) or 1
            shares = {w: u / total for w, u in rows}
            cur = self._db.execute(
                "INSERT INTO hits(ts,pool,target,privkey,address,amount_sats,"
                "eligible) VALUES(?,?,?,?,?,?,?)",
                (now, pool, target, privkey, address, amount_sats,
                 json.dumps(shares)))
            hid = cur.lastrowid
            # accumulate found key (admin-only)
            self._db.execute(
                "INSERT INTO found_keys(ts,pool,privkey,address,amount_sats,"
                "source) VALUES(?,?,?,?,?,?)",
                (now, pool, privkey, address, amount_sats, source))
            # bump hit counters for eligible workers
            for w, _ in rows:
                self._db.execute(
                    "UPDATE workers SET hits=hits+1 WHERE pool=? AND worker=?",
                    (pool, w))
            # reset period counters for ALL workers in this pool
            self._db.execute(
                "UPDATE workers SET period_units=0 WHERE pool=?", (pool,))
            self._db.commit()
            return hid

    def privkey_recorded(self, privkey: str) -> bool:
        """True if this privkey is already in found_keys (dedupe hits)."""
        with self._lock:
            return self._db.execute(
                "SELECT 1 FROM found_keys WHERE privkey=? LIMIT 1",
                (privkey,)).fetchone() is not None

    def hit_shares(self):
        """Per-hit reward breakdown for the admin: worker -> share of the
        cut for THAT hit. Never includes privkey material."""
        with self._lock:
            rows = self._db.execute(
                "SELECT id,pool,target,ts,address,amount_sats,eligible,"
                "revealed FROM hits ORDER BY id").fetchall()
        out = []
        for rid, pool, target, ts, addr, sats, elig, rev in rows:
            try:
                shares = json.loads(elig or "{}")
            except Exception:
                shares = {}
            out.append({"id": rid, "pool": pool, "target": target,
                        "ts": ts, "address": addr, "amount_sats": sats,
                        "revealed": bool(rev), "shares": shares})
        return out

    def leaderboard(self, pool: str, limit: int = 100):
        with self._lock:
            rows = self._db.execute(
                "SELECT worker,units,period_units,hits,last_seen "
                "FROM workers WHERE pool=? ORDER BY units DESC LIMIT ?",
                (pool, limit)).fetchall()
            tot = self._db.execute(
                "SELECT COALESCE(SUM(units),0) FROM workers WHERE pool=?",
                (pool,)).fetchone()[0] or 1
            ptot = self._db.execute(
                "SELECT COALESCE(SUM(period_units),0) FROM workers "
                "WHERE pool=?", (pool,)).fetchone()[0]
        return [{"worker": w, "units": u, "period_units": p, "hits": h,
                 "last_seen": ls,
                 "share": u / tot,
                 "pshare": (p / ptot) if ptot else 0.0}
                for w, u, p, h, ls in rows]

    # -- found keys (admin-only) -------------------------------------------------

    def found_keys(self):
        """Metadata only -- NEVER returns privkey."""
        with self._lock:
            return self._db.execute(
                "SELECT id,pool,ts,address,amount_sats,source,revealed "
                "FROM found_keys ORDER BY id").fetchall()

    def reveal_found_key(self, key_id: int, admin: str):
        with self._lock:
            self._db.execute(
                "UPDATE found_keys SET revealed=1 WHERE id=?", (key_id,))
            self.event("admin", admin, "key_reveal", f"found_key_id={key_id}")
            row = self._db.execute(
                "SELECT privkey FROM found_keys WHERE id=?", (key_id,)).fetchone()
            return row[0] if row else None

    # -- kangaroo-pool compat (v1 names) ------------------------------------------

    def record_solution(self, puzzle: int, privkey_hex: str, work_id: int,
                        pool: str = "kangaroo"):
        hid = self.record_hit(pool, f"puzzle#{puzzle}", privkey_hex,
                              "", 0, f"work_id={work_id}")
        # v1 API returned rowid; hits table is the same idea
        return hid

    def reveal_solution(self, solution_id, admin: str):
        return self.reveal_found_key(int(solution_id), admin)

    def solution_status(self):
        with self._lock:
            return self._db.execute(
                "SELECT id,pool,target,ts,revealed FROM hits ORDER BY id"
            ).fetchall()

    # -- scanned ranges (scan pool memory) ----------------------------------------

    def scanned_ranges(self, source: str):
        with self._lock:
            return [(int(a), int(b)) for a, b in self._db.execute(
                "SELECT start_k,end_k FROM scanned_ranges WHERE source=?",
                (source,)).fetchall()]

    def mark_scanned(self, source: str, start_k: int, end_k: int,
                     worker: str):
        with self._lock:
            self._db.execute(
                "INSERT INTO scanned_ranges(source,start_k,end_k,worker,ts)"
                " VALUES(?,?,?,?,?)",
                (source, str(start_k), str(end_k), worker, time.time()))
            self._db.commit()

    # -- nonce pool: collected signature records -------------------------------

    def add_nonce_sigs(self, records):
        """Insert signature records; returns count actually inserted
        (duplicates are ignored via the UNIQUE constraint)."""
        now = time.time()
        inserted = 0
        bumped = {}
        with self._lock:
            for rec in records:
                cur = self._db.execute(
                    "INSERT OR IGNORE INTO nonce_sigs"
                    "(pubkey,r,s,z,txid,vin,addr,worker,ts)"
                    " VALUES(?,?,?,?,?,?,?,?,?)",
                    (rec.get("pubkey", ""), rec.get("r", ""),
                     rec.get("s", ""), rec.get("z", ""),
                     rec.get("txid", ""), rec.get("vin"),
                     rec.get("addr", ""), rec.get("worker", ""), now))
                if cur.rowcount:
                    inserted += 1
                    if rec.get("z"):
                        bumped[rec.get("pubkey", "")] = \
                            bumped.get(rec.get("pubkey", ""), 0) + 1
            for pub, n in bumped.items():
                self._db.execute(
                    "INSERT INTO nonce_pub_counts(pubkey,n) VALUES(?,?)"
                    " ON CONFLICT(pubkey) DO UPDATE SET n=n+?",
                    (pub, n, n))
            self._db.commit()
        return inserted

    def nonce_group(self, pubkey: str, r: str):
        """All stored sig records sharing (pubkey, r) -- dup-r candidates."""
        with self._lock:
            return self._db.execute(
                "SELECT pubkey,r,s,z,txid,vin,addr,worker FROM nonce_sigs"
                " WHERE pubkey=? AND r=? ORDER BY id",
                (pubkey, r)).fetchall()

    def nonce_pubkey_sigs(self, pubkey: str, limit: int = 500):
        """All stored sig records for one pubkey (any r) -- used by the
        related-nonce (k+/-c) check."""
        with self._lock:
            return self._db.execute(
                "SELECT pubkey,r,s,z,txid,vin,addr,worker FROM nonce_sigs"
                " WHERE pubkey=? ORDER BY id DESC LIMIT ?",
                (pubkey, limit)).fetchall()

    def nonce_sig_total(self) -> int:
        with self._lock:
            return self._db.execute(
                "SELECT COUNT(*) FROM nonce_sigs").fetchone()[0]

    def _pub_counts_ready(self):
        """One-time backfill of nonce_pub_counts from nonce_sigs.
        Runs the expensive GROUP BY exactly once per database."""
        row = self._db.execute(
            "SELECT v FROM nonce_meta WHERE k='pub_counts'").fetchone()
        if row:
            return
        self._db.execute(
            "INSERT INTO nonce_pub_counts(pubkey,n)"
            " SELECT pubkey, COUNT(*) FROM nonce_sigs"
            " WHERE z IS NOT NULL AND z != '' GROUP BY pubkey"
            " ON CONFLICT(pubkey) DO UPDATE SET n=excluded.n")
        self._db.execute(
            "INSERT OR REPLACE INTO nonce_meta(k,v)"
            " VALUES('pub_counts','1')")
        self._db.commit()

    def nonce_pubkey_counts(self, min_count: int = 5):
        """[(pubkey, sig_count)] for HNP cluster selection.
        Served from the incrementally-maintained counts table -- the
        first call pays a one-time backfill over nonce_sigs."""
        with self._lock:
            self._pub_counts_ready()
            return self._db.execute(
                "SELECT pubkey, n FROM nonce_pub_counts"
                " WHERE n >= ? ORDER BY n DESC",
                (min_count,)).fetchall()

    def hnp_mark(self, pubkey: str, worker: str, privkey=None):
        """Record that a pubkey cluster was lattice-analyzed."""
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO nonce_hnp(pubkey,worker,ts,privkey)"
                " VALUES(?,?,?,?)",
                (pubkey, worker, time.time(), privkey))
            self._db.commit()

    def hnp_done(self):
        """set() of pubkeys already analyzed by the HNP lane."""
        with self._lock:
            return {r[0] for r in self._db.execute(
                "SELECT pubkey FROM nonce_hnp")}


class FirestoreLedger:
    """Firestore-backed ledger (optional). Mirrors SqliteLedger semantics.

    Collections: workers/{pool}_{worker}, hits/{auto}, found_keys/{auto},
    scanned_ranges/{auto}, events/{auto}, users/{uid}.
    """

    def __init__(self):
        import firebase_admin
        from firebase_admin import credentials, firestore
        if not firebase_admin._apps:
            cred_path = (os.environ.get("FIREBASE_SERVICE_ACCOUNT")
                         or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"))
            cred = (credentials.Certificate(cred_path) if cred_path
                    and os.path.exists(cred_path)
                    else credentials.ApplicationDefault())
            firebase_admin.initialize_app(cred)
        self._fs = firestore.client()

    def _wref(self, pool, worker):
        return self._fs.collection("workers").document(f"{pool}_{worker}")

    def credit(self, pool, worker, units):
        from google.cloud import firestore as gcf
        now = time.time()
        self._wref(pool, worker).set(
            {"pool": pool, "worker": worker,
             "units": gcf.Increment(units),
             "period_units": gcf.Increment(units),
             "last_seen": now, "first_seen": gcf.SERVER_TIMESTAMP},
            merge=True)

    def credit_dps(self, worker, dps):
        self.credit("kangaroo", worker, dps)

    def register_worker(self, pool, worker, email=None):
        self.event(pool, worker, "register", email or "")
        if pool == "scan":
            email = email or self._email_for_address(worker)
            if email:
                self._wref(pool, worker).set({"email": email}, merge=True)

    def _email_for_address(self, worker):
        try:
            q = (self._fs.collection("users")
                 .where("addresses", "array_contains", worker)
                 .limit(1).stream())
            for d in q:
                return d.to_dict().get("email")
        except Exception:
            pass
        return None

    def event(self, pool, worker, kind, detail=""):
        self._fs.collection("events").add(
            {"ts": time.time(), "pool": pool, "worker": worker,
             "kind": kind, "detail": detail})

    def record_hit(self, pool, target, privkey, address, amount_sats,
                   source=""):
        # Firestore path: compute shares client-side then write.
        now = time.time()
        hits = list(self._fs.collection("hits")
                    .where("pool", "==", pool).stream())
        prev_ts = max((h.to_dict().get("ts", 0) for h in hits), default=0)
        workers = (self._fs.collection("workers")
                   .where("pool", "==", pool).stream())
        shares = {}
        for d in workers:
            w = d.to_dict()
            if (w.get("period_units", 0) or 0) > 0:
                shares[w["worker"]] = w["period_units"]
        tot = sum(shares.values()) or 1
        shares = {w: u / tot for w, u in shares.items()}
        doc = self._fs.collection("hits").document()
        doc.set({"ts": now, "pool": pool, "target": target,
                 "privkey": privkey, "address": address,
                 "amount_sats": amount_sats, "eligible": shares})
        self._fs.collection("found_keys").document().set(
            {"ts": now, "pool": pool, "privkey": privkey, "address": address,
             "amount_sats": amount_sats, "source": source})
        for w in shares:
            self._wref(pool, w).set(
                {"hits": gcf_increment(1)}, merge=True)
        # reset period_units for pool workers
        for d in workers:
            self._wref(pool, d.id.split("_", 1)[1]).set(
                {"period_units": 0}, merge=True)
        return doc.id

    def privkey_recorded(self, privkey):
        q = (self._fs.collection("found_keys")
             .where("privkey", "==", privkey).limit(1).stream())
        return any(True for _ in q)

    def hit_shares(self):
        out = []
        for d in self._fs.collection("hits").stream():
            h = d.to_dict()
            out.append({"id": d.id, "pool": h.get("pool"),
                        "target": h.get("target"), "ts": h.get("ts"),
                        "address": h.get("address"),
                        "amount_sats": h.get("amount_sats"),
                        "revealed": bool(h.get("revealed", False)),
                        "shares": h.get("eligible") or {}})
        return out

    def leaderboard(self, pool, limit=100):
        docs = (self._fs.collection("workers").where("pool", "==", pool)
                .order_by("units", direction="DESCENDING")
                .limit(limit).stream())
        rows = [(d.to_dict().get("worker"), d.to_dict().get("units", 0),
                 d.to_dict().get("period_units", 0),
                 d.to_dict().get("hits", 0)) for d in docs]
        tot = sum(u for _, u, _, _ in rows) or 1
        ptot = sum(p for _, _, p, _ in rows)
        return [{"worker": w, "units": u, "period_units": p, "hits": h,
                 "share": u / tot, "pshare": (p / ptot) if ptot else 0.0}
                for w, u, p, h in rows]

    def found_keys(self):
        return [(d.id, d.to_dict().get("pool"), d.to_dict().get("ts"),
                 d.to_dict().get("address"), d.to_dict().get("amount_sats"),
                 d.to_dict().get("source"), d.to_dict().get("revealed", False))
                for d in self._fs.collection("found_keys").stream()]

    def reveal_found_key(self, key_id, admin):
        ref = self._fs.collection("found_keys").document(str(key_id))
        doc = ref.get()
        if not doc.exists:
            return None
        ref.update({"revealed": True})
        self.event("admin", admin, "key_reveal", f"found_key_id={key_id}")
        return doc.to_dict().get("privkey")

    def record_solution(self, puzzle, privkey_hex, work_id):
        return self.record_hit("kangaroo", f"puzzle#{puzzle}", privkey_hex,
                               "", 0, f"work_id={work_id}")

    def reveal_solution(self, solution_id, admin):
        return self.reveal_found_key(solution_id, admin)

    def solution_status(self):
        return [(d.id, d.to_dict().get("pool"), d.to_dict().get("target"),
                 d.to_dict().get("ts"), d.to_dict().get("revealed", False))
                for d in self._fs.collection("hits").stream()]

    def scanned_ranges(self, source):
        return [(int(d.to_dict()["start_k"]), int(d.to_dict()["end_k"]))
                for d in self._fs.collection("scanned_ranges")
                .where("source", "==", source).stream()]

    def mark_scanned(self, source, start_k, end_k, worker):
        self._fs.collection("scanned_ranges").document().set(
            {"source": source, "start_k": str(start_k), "end_k": str(end_k),
             "worker": worker, "ts": time.time()})

    # -- nonce pool stubs (firestore backend: sig store not implemented) ----

    def add_nonce_sigs(self, records):
        return 0

    def nonce_group(self, pubkey, r):
        return []

    def nonce_pubkey_sigs(self, pubkey, limit=500):
        return []

    def nonce_sig_total(self):
        return 0

    def nonce_pubkey_counts(self, min_count=5):
        return []

    def hnp_mark(self, pubkey, worker, privkey=None):
        pass

    def hnp_done(self):
        return set()


def gcf_increment(n):
    from google.cloud import firestore as gcf
    return gcf.Increment(n)


def make_ledger(kind: str | None = None):
    kind = kind or os.environ.get("KPOOL_LEDGER", "sqlite")
    if kind == "firestore":
        return FirestoreLedger()
    return SqliteLedger(os.environ.get("KPOOL_LEDGER_DB", "ledger.db"))
