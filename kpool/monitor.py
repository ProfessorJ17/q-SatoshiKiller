"""Balance monitor: poll addresses for unspent changes.

Used for (a) puzzle addresses -- alert when balances change, and
(b) found_keys addresses -- detect NEW deposits after a hit (the ledger's
hit rule then splits the *next* hit among workers active since this one).

Balance provider is injectable; default hits mempool.space's public API.
"""

import json
import threading
import time
import urllib.request


class BalanceMonitor:
    def __init__(self, interval: float = 300.0, timeout: float = 10.0,
                 balance_fn=None, on_change=None):
        self.interval = interval
        self.timeout = timeout
        self._balance_fn = balance_fn or self._mempool_balance
        self.on_change = on_change or (lambda *a: None)
        self._targets = {}          # label -> {"address": str}
        self._last = {}             # label -> sats
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None

    # -- balance providers ------------------------------------------------------

    @staticmethod
    def _mempool_balance(address: str) -> int:
        url = f"https://mempool.space/api/address/{address}"
        with urllib.request.urlopen(url, timeout=10) as r:
            d = json.loads(r.read())
        cs = d.get("chain_stats", {})
        ms = d.get("mempool_stats", {})
        funded = cs.get("funded_txo_sum", 0) + ms.get("funded_txo_sum", 0)
        spent = cs.get("spent_txo_sum", 0) + ms.get("spent_txo_sum", 0)
        return funded - spent

    # -- API ---------------------------------------------------------------------

    def add(self, label: str, address: str):
        with self._lock:
            self._targets[label] = {"address": address}

    def remove(self, label: str):
        with self._lock:
            self._targets.pop(label, None)
            self._last.pop(label, None)

    def snapshot(self):
        with self._lock:
            return {k: dict(v) for k, v in self._targets.items()}, dict(self._last)

    def check_once(self):
        with self._lock:
            items = list(self._targets.items())
        for label, t in items:
            try:
                bal = self._balance_fn(t["address"])
            except Exception:
                continue
            prev = self._last.get(label)
            self._last[label] = bal
            # first observation reports old=None so callers can baseline
            # or auto-disable dead (solved/swept) addresses at 0 balance
            if bal != prev:
                self.on_change(label, t["address"], prev, bal)

    def start(self):
        if self._thread:
            return
        def loop():
            while not self._stop.wait(self.interval):
                self.check_once()
        self._thread = threading.Thread(target=loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
