"""Web-keyspace pool server (pool 5) -- JSON-lines over TCP.

Workers are assigned PAGE RANGES of keyspace-directory sites
(allprivatekeys.com-style paginated WIF/hex private-key listings,
leaked-key and brainwallet pages, etc.). Workers fetch pages, extract
candidate private keys, check them against the watchlist (and
optionally re-check balances via Esplora for "with balance" sources),
and report hits. The server validates every hit server-side --
workers can't fake them.

Reuses ScanPoolServer's hit validation, phase advance, controls and
leaderboard; only the assignment payload differs (page URL template +
per-source balance flag) and credit is keys-extracted, not pages.

web_sources.json:
  {"sources": {"web-<name>": {
      "url": "https://site/path?page={page}",   # {page} = page index
      "ranges": [["0", "<pages>"]],
      "balance": true|false                      # re-check unspent?
  }}}
"""

from .scanserver import ScanPoolServer


class WebSources:
    """Page-range sources: url template + integer page space."""

    def __init__(self, path: str = "web_sources.json"):
        import json
        import os
        self.specs = {}
        if os.path.exists(path):
            with open(path) as f:
                self.specs = json.load(f).get("sources", {})
        if not self.specs:
            # NOTE: the deterministic sequential-WIF browser
            # (all-bitcoin-private-keys-list) is intentionally NOT a web
            # source -- it's the same keyspace as seq-low/seq-high,
            # which scan locally for free. Web pool = curated lists
            # only (leaked/brainwallet "with balance" pages).
            self.specs = {
                "web-apk-leaked": {
                    "url": "https://allprivatekeys.com/"
                           "leaked-bitcoin-keys?page={page}",
                    "ranges": [["0", "400000"]],
                    "balance": True},
                "web-apk-brain": {
                    "url": "https://allprivatekeys.com/"
                           "hacked-brainwallets-with-balance?page={page}",
                    "ranges": [["0", "4000"]],
                    "balance": True},
            }
        from .sources import SourceRegistry
        self.registry = SourceRegistry.__new__(SourceRegistry)
        self.registry.sources = {}
        for name, spec in self.specs.items():
            ranges = [[int(a), int(b)] for a, b in spec.get("ranges", [])
                      if int(b) > int(a)]
            if not ranges:
                continue
            ranges.sort()
            self.registry.sources[name] = {"url": spec["url"],
                                           "ranges": ranges}

    def names(self):
        return self.registry.names()


class WebPoolServer(ScanPoolServer):
    def __init__(self, ledger, sources: WebSources, unit_pages: int = 10,
                 **kw):
        kw.setdefault("pool_name", "web")
        super().__init__(ledger, sources.registry,
                         unit_keys=unit_pages, **kw)
        self.web_specs = sources.specs
        self.unit_pages = unit_pages

    async def _assign(self, w, source: str):
        if source not in self.sources.sources:
            await w.send({"op": "error", "why": "unknown source"})
            return
        if self.controls and not self.controls.enabled(self.pool_name,
                                                       source):
            await w.send({"op": "exhausted", "source": source,
                          "disabled": True})
            return
        self._ensure_phase()
        if self.phase_source and source != self.phase_source:
            await w.send({"op": "exhausted", "source": source})
            return
        cur = self._cursors.get(source, 0)
        self._cursors[source] = cur + self.unit_pages
        gap = self.sources.next_assignment(
            source, self._scanned.get(source, []), self.unit_pages,
            cursor=cur)
        if gap is None:
            self._archive_if_done(source)
            await w.send({"op": "exhausted", "source": source})
            return
        start, end = gap
        w.last_source = source
        spec = self.web_specs.get(source, {})
        await w.send({"op": "assignment", "source": source,
                      "start": str(start), "end": str(end),
                      "pages": end - start,
                      "page_url": spec.get("url", ""),
                      "balance": bool(spec.get("balance"))})

    async def _unit_done(self, w, msg: dict):
        """Credit = keys extracted (not pages); coverage = page range."""
        try:
            start = int(msg["start"]); end = int(msg["end"])
        except Exception:
            await w.send({"op": "error", "why": "bad unit_done"})
            return
        if end <= start or (end - start) > self.unit_pages * 4:
            await w.send({"op": "error", "why": "bad range"})
            return
        raw = msg.get("keys")
        try:
            keys = int(raw) if raw is not None else (end - start)
        except (TypeError, ValueError):
            keys = -1
        if keys < 0 or keys > self.unit_pages * 10000:
            await w.send({"op": "error", "why": "bad keys"})
            return
        self.ledger.credit(self.pool_name, w.name, keys)
        src = msg.get("source") or w.last_source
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
        self.ledger.event(self.pool_name, w.name, "unit_done",
                          f"{src} pages[{start},{end}) keys={keys}")
        await w.send({"op": "credited", "units": keys})
