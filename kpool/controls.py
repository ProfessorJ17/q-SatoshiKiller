"""Pool control toggles: per-source / per-puzzle enable flags + phase.

Persisted to a small JSON file (default controls.json in the cwd) so
toggles survive restarts and work regardless of ledger backend. Keys are
"<pool>:<name>" -- e.g. "puzzle:pz-71", "scan:seq-high",
"kangaroo:140". Everything defaults to enabled; the file only stores the
disabled set.

"meta" holds per-pool extra state -- currently just the scan pools'
"phase" (the single source currently being served, e.g. "pz-71"). When a
phase is set, only that source is assigned; on a hit the server advances
to the next enabled source automatically.
"""

import json
import os
import threading


class Controls:
    def __init__(self, path: str = "controls.json"):
        self.path = path
        self._lock = threading.Lock()
        self._disabled = set()
        self._meta = {}
        if os.path.exists(path):
            try:
                with open(path) as f:
                    data = json.load(f)
                self._disabled = set(data.get("disabled", []))
                self._meta = dict(data.get("meta", {}))
            except Exception as e:
                print(f"[controls] could not read {path}: {e}")

    @staticmethod
    def _key(pool: str, name) -> str:
        return f"{pool}:{name}"

    def enabled(self, pool: str, name) -> bool:
        return self._key(pool, name) not in self._disabled

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"disabled": sorted(self._disabled),
                       "meta": self._meta}, f)
        os.replace(tmp, self.path)

    def set(self, pool: str, name, enabled: bool):
        key = self._key(pool, name)
        with self._lock:
            if enabled:
                self._disabled.discard(key)
            else:
                self._disabled.add(key)
            self._save()

    def disabled(self) -> list:
        with self._lock:
            return sorted(self._disabled)

    # -- phase / meta ---------------------------------------------------------

    def meta(self, pool: str):
        return self._meta.get(pool)

    def set_meta(self, pool: str, value):
        with self._lock:
            if value is None:
                self._meta.pop(pool, None)
            else:
                self._meta[pool] = value
            self._save()
