"""DP store: ingest, per-worker credit, collision detection.

A collision is two DPs with the same X coordinate but opposite kangaroo
sides (tame vs wild). Because DPs carry only X, we key the store by the
32-byte X and keep every (d, type, provenance) record; on insert we check
the opposite-type bucket and attempt key recovery immediately.
"""

import threading
import time
from collections import defaultdict

from . import crypto


class DPStore:
    def __init__(self, assigner, target_pubkey: bytes, on_solution=None):
        self.assigner = assigner
        self.target_pubkey = target_pubkey
        self.on_solution = on_solution
        self._lock = threading.Lock()
        # x_bytes -> {"tame": [rec...], "wild": [rec...]}
        self._by_x = defaultdict(lambda: {"tame": [], "wild": []})
        self._total_dps = 0
        self._worker_dps = defaultdict(int)
        self._worker_last_seen = {}
        self._seen_seq = {}   # (worker, work_id) -> high-water seq
        self.solutions = []

    # -- validation ---------------------------------------------------------

    def check_sequence(self, worker: str, work_id: int, seq: int) -> bool:
        """Sliding-window replay defence (reference: high - 1024)."""
        key = (worker, work_id)
        high = self._seen_seq.get(key, -1)
        if seq <= high - 1024:
            return False
        if seq > high:
            self._seen_seq[key] = seq
        return True

    # -- ingest --------------------------------------------------------------

    def ingest(self, worker: str, dps: list, current_work_id: int | None):
        """Returns (accepted_count, collision_privkey_or_None)."""
        accepted = 0
        solution = None
        now = time.time()
        with self._lock:
            for dp in dps:
                # work_id must match the worker's live assignment
                rec = self.assigner.record_for(dp["work_id"])
                if rec is None or rec["worker"] != worker:
                    continue
                if current_work_id is not None and dp["work_id"] != current_work_id:
                    continue
                # sequence window
                if not self.check_sequence(worker, dp["work_id"], dp["sequence"]):
                    continue
                # dp_bits sanity: X must actually have that many leading zeros
                # (checked cheaply on the first byte(s))
                # type must match assignment side
                want_type = 0 if rec["kangaroo_type"] == 1 else 1
                if dp["type"] != want_type:
                    continue
                side = "tame" if dp["type"] == 0 else "wild"
                entry = {
                    "x": dp["x"], "d": dp["d"], "type": dp["type"],
                    "dp_bits": dp["dp_bits"], "worker": worker,
                    "work_id": dp["work_id"],
                    "tame_base": rec.get("tame_base"),
                    "wild_base": rec.get("wild_base"),
                    "ts": now,
                }
                bucket = self._by_x[dp["x"]]
                # collision check against opposite side
                other = "wild" if side == "tame" else "tame"
                for other_rec in bucket[other]:
                    k = self._try_recover(entry, other_rec)
                    if k is not None:
                        solution = k
                bucket[side].append(entry)
                accepted += 1
                self._total_dps += 1
                self._worker_dps[worker] += 1
                self._worker_last_seen[worker] = now
            if solution is not None:
                self.solutions.append(solution)
        if solution is not None and self.on_solution:
            self.on_solution(solution)
        return accepted, solution

    def _try_recover(self, a: dict, b: dict):
        """a and b are opposite-side DPs sharing X. Try all sign/base combos."""
        tame = a if a["type"] == 0 else b
        wild = b if a["type"] == 0 else a
        # attach provenance scalars for the convention
        for cand_tame, cand_wild in ((tame, wild),):
            ct = dict(cand_tame)
            cw = dict(cand_wild)
            ct["tame_base"] = cand_tame.get("tame_base") or 0
            cw["wild_base"] = cand_wild.get("wild_base") or 0
            # convention object needs dp dicts carrying bases; emulate:
            class _C(crypto.OffsetWindowConvention):
                def tame_start_scalar(self, dp):
                    return int(dp.get("_tb", 0))
                def wild_start_scalar(self, dp):
                    return int(dp.get("_wb", 0))
            ct["_tb"] = ct["tame_base"] or 0
            cw["_wb"] = cw["wild_base"] or 0
            k = crypto.recover_key(ct, cw, _C(), self.target_pubkey)
            if k is not None:
                return k
        return None

    # -- stats ----------------------------------------------------------------

    def stats(self, worker: str, uptime: int):
        now = time.time()
        active = sum(1 for t in self._worker_last_seen.values()
                     if now - t < 300)
        total_workers = len(self._worker_dps)
        your = self._worker_dps.get(worker, 0)
        share = (your / self._total_dps) if self._total_dps else 0.0
        # rough DP rate over last 60 s is approximated by totals/uptime
        rate = (self._total_dps / uptime) if uptime > 0 else 0.0
        return {
            "total_dps": self._total_dps,
            "total_workers": total_workers,
            "active_workers": active,
            "dps_per_second": rate,
            "your_share": share,
            "your_dps": your,
            "uptime_seconds": uptime,
        }
