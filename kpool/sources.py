"""Scan-source registry for the sequential/weak-key pool.

A "source" is a named set of private-key ranges [start, end) that workers
scan linearly (key -> pubkey -> address -> check unspent). Sites like
privatekeys.pw publish exactly these kinds of ranges; add more by editing
sources.json -- the server remembers scanned areas per source so no range
is ever handed out twice.

sources.json format:
  {"sources": {"<name>": {"url": "...", "ranges": [["start","end"], ...]}}}
Keys are decimal integers (Python ints, arbitrary precision).
"""

import json
import os
from bisect import bisect_right

DEFAULT_SOURCES = {
    # classic sequential low keys -- the territory privatekeys.pw-style
    # sites cover; new deposits still trickle in
    "seq-low": {
        "url": "https://privatekeys.pw",
        "ranges": [["1", str(1 << 32)]],
    },
    # literal-key continuation past 2^32 -- GPU workers exhausted seq-low
    # and need somewhere honest to keep scanning (NOT pat-* index space)
    "seq-high": {
        "url": "internal:sequential-2^32-to-2^36",
        "ranges": [[str(1 << 32), str(1 << 36)]],
    },
    # unsolved small puzzles are sequential-scan territory too
    # (address-only => no kangaroo shortcut). Ranges added dynamically
    # from puzzles.py for n where pubkey is NOT exposed.
}


def _pattern_defaults() -> dict:
    """Built-in low-entropy ('seedscan') sources.

    Ranges are GENERATOR INDEX spaces, not literal privkeys: worker index i
    maps to one candidate key via kpool.patterns. Sizes are computed from
    the generators themselves so they can't drift. Passphrase sources are
    NOT built in -- the space depends on the wordlist; register e.g.
    "pat-pass-rockyou" in sources.json with range [0, words x mutations).
    """
    from .patterns import (Bip39MtGen, Bip39SeqGen, Bip39WeakGen, DevKeysGen,
                           GlibcGen, HexPatGen, JavaGen, Lcg32Gen, MwcGen,
                           Mt32Gen, Pad32Gen, SrandGen, XorShiftGen)
    return {
        "pat-mt32": {
            "url": "internal:mt19937-32bit-seed",
            "ranges": [["0", str(Mt32Gen().space())]],
        },
        "pat-srand": {
            "url": "internal:srand-time-2009-2026",
            "ranges": [["0", str(SrandGen().space())]],
        },
        "pat-hex": {
            "url": "internal:hex-patterns",
            "ranges": [["0", str(HexPatGen().space())]],
        },
        "pat-bip39-mt32": {
            "url": "internal:trustwallet-bip39-mt32",
            "ranges": [["0", str(Bip39MtGen().space())]],
        },
        "pat-lcg": {
            "url": "internal:lcg-32bit-seeds-4variants",
            "ranges": [["0", str(Lcg32Gen().space())]],
        },
        "pat-xorshift": {
            "url": "internal:xorshift-32-64-32bit-seeds",
            "ranges": [["0", str(XorShiftGen().space())]],
        },
        "pat-java": {
            "url": "internal:java-util-random-32bit-seeds",
            "ranges": [["0", str(JavaGen().space())]],
        },
        "pat-glibc": {
            "url": "internal:glibc-random-type3-time-2009-2026",
            "ranges": [["0", str(GlibcGen().space())]],
        },
        "pat-bip39weak": {
            "url": "internal:bip39-patterned-entropy",
            "ranges": [["0", str(Bip39WeakGen().space())]],
        },
        "pat-mwc": {
            "url": "internal:mwc1616-old-js-math-random",
            "ranges": [["0", str(MwcGen().space())]],
        },
        "pat-pad32": {
            "url": "internal:padded-truncated-32bit-patterns",
            "ranges": [["0", str(Pad32Gen().space())]],
        },
        "pat-bip39seq": {
            "url": "internal:bip39-sequential-entropy",
            "ranges": [["0", str(Bip39SeqGen().space())]],
        },
        "pat-dev": {
            "url": "internal:hardcoded-dev-test-keys",
            "ranges": [["0", str(DevKeysGen().space())]],
        },
    }


class SourceRegistry:
    def __init__(self, path: str | None = None):
        self.sources = {}
        data = {}
        if path and os.path.exists(path):
            with open(path) as f:
                data = json.load(f).get("sources", {})
        merged = {**DEFAULT_SOURCES, **_pattern_defaults(), **data}
        for name, spec in merged.items():
            self.add_source(name, spec.get("url", ""), spec.get("ranges", []))

    def add_source(self, name: str, url: str, ranges: list):
        norm = [(int(a), int(b)) for a, b in ranges if int(b) > int(a)]
        norm.sort()
        self.sources[name] = {"url": url, "ranges": norm}

    def names(self):
        return sorted(self.sources)

    def total_keys(self, name: str) -> int:
        return sum(b - a for a, b in self.sources[name]["ranges"])

    # -- gap finding ---------------------------------------------------------

    @staticmethod
    def _subtract(ranges, scanned):
        """ranges - scanned -> list of [a,b) gaps."""
        gaps = []
        for a, b in ranges:
            cur = a
            for sa, sb in scanned:
                if sb <= cur or sa >= b:
                    continue
                if sa > cur:
                    gaps.append((cur, min(sa, b)))
                cur = max(cur, sb)
                if cur >= b:
                    break
            if cur < b:
                gaps.append((cur, b))
        return gaps

    def next_assignment(self, name: str, scanned: list, unit: int,
                        cursor: int = 0):
        """Return (start,end) of up to `unit` unscanned keys, or None.

        `cursor` is a rotating offset so concurrent workers spread across
        the source instead of all hitting the same frontier.
        """
        spec = self.sources.get(name)
        if not spec:
            return None
        gaps = self._subtract(spec["ranges"], scanned)
        if not gaps:
            return None
        # flatten gap list into candidate windows; pick by cursor rotation
        total = sum(b - a for a, b in gaps)
        if total <= 0:
            return None
        pos = cursor % total
        for a, b in gaps:
            size = b - a
            if pos >= size:
                pos -= size
                continue
            start = a + pos
            end = min(start + unit, b)
            return start, end
        return None

    def coverage(self, name: str, scanned: list):
        total = self.total_keys(name)
        done = sum(b - a for a, b in scanned)
        return done, total
