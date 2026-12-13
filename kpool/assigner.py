"""Work assignment: split a puzzle range into chunks and hand out
tame/wild sub-windows.

Anti-cheat property (v1.5): every worker gets exactly ONE kangaroo side
(TAME_ONLY or WILD_ONLY) and a disjoint [offset_a, offset_b) window inside
the chunk. Same-type windows never overlap; tame and wild windows are
issued from separate offset namespaces so the server alone sees both
sides of every collision.

Chunking strategy: the kangaroo cost is ~sqrt(W) regardless of how the
range is sliced, so chunks exist mainly for work_id attestation and
reconnect reissue -- not for search-order coverage. We therefore issue
large chunks (default ~2^48 of key space) and subdivide the *offset
window* per worker so many workers can share one chunk concurrently.
"""

import itertools
import threading


class Assigner:
    def __init__(self, puzzle: dict, chunk_bits: int = 48,
                 window_bits: int = 40, dp_bits: int = 24):
        self.puzzle = puzzle
        self.range_start = puzzle["range_start"]
        self.range_end = puzzle["range_end"]
        self.chunk_size = 1 << chunk_bits
        self.window_size = 1 << window_bits
        self.dp_bits = dp_bits
        self._lock = threading.Lock()
        self._work_seq = itertools.count(1)
        # per (kangaroo_type) next free offset cursor inside current chunk
        self._chunk_index = 0
        self._cursor = {1: 0, 2: 0}   # kangaroo_type -> next window start (chunk-relative)
        self._active = {}             # work_id -> assignment record

    # -- internals ---------------------------------------------------------

    def _chunk_bounds(self, chunk_index: int):
        base = self.range_start + chunk_index * self.chunk_size
        end = min(base + self.chunk_size - 1, self.range_end)
        return base, end

    def _next_chunk_if_needed(self):
        """Advance to a fresh chunk when either side's cursor is exhausted."""
        while True:
            cstart, cend = self._chunk_bounds(self._chunk_index)
            if cstart > self.range_end:
                raise RuntimeError("puzzle range exhausted")
            chunk_len = cend - cstart + 1
            if (self._cursor[1] + self.window_size <= chunk_len and
                    self._cursor[2] + self.window_size <= chunk_len):
                return self._chunk_index, cstart, cend, chunk_len
            self._chunk_index += 1
            self._cursor = {1: 0, 2: 0}

    # -- public API --------------------------------------------------------

    def assign(self, worker_name: str, prefer_type: int | None = None):
        """Return a WorkAssignment dict for `worker_name`.

        Alternates TAME/WILD per connection to keep herds balanced.
        `prefer_type` (1 or 2) overrides for testing.
        """
        with self._lock:
            chunk_index, cstart, cend, chunk_len = self._next_chunk_if_needed()
            ktype = prefer_type or (1 if self._work_seq.__next__() % 2 else 2)
            off_a = self._cursor[ktype]
            off_b = min(off_a + self.window_size, chunk_len)
            self._cursor[ktype] = off_b
            work_id = next(self._work_seq)
            rec = {
                "work_id": work_id,
                "worker": worker_name,
                "puzzle_n": self.puzzle["n"],
                "kangaroo_type": ktype,
                "chunk_index": chunk_index,
                "chunk_start": cstart,
                "chunk_end": cend,
                "offset_a": off_a,
                "offset_b": off_b,
                # scalars the server will use at collision time:
                # tame walks measure absolute scalars from G;
                # wild walks measure distance from Q plus this base.
                "tame_base": (cstart + off_a) if ktype == 1 else None,
                "wild_base": (cstart + off_a) if ktype == 2 else None,
            }
            self._active[work_id] = rec
            return {
                "pubkey": self.puzzle["pubkey"],
                "range_start": cstart + off_a,
                "range_end": cstart + off_b - 1,
                "dp_bits": self.dp_bits,
                "work_id": work_id,
                "kangaroo_type": ktype,
                "start_offset_a": off_a,
                "start_offset_b": off_b,
                "_record": rec,
            }

    def record_for(self, work_id: int):
        return self._active.get(work_id)

    def release(self, work_id: int):
        with self._lock:
            self._active.pop(work_id, None)
