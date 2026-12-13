"""Build a scan-worker watchlist (hash160 hex, one per line).

Recall is the scan pool's bottleneck: the GPU only reports candidates
whose hash160 is on this list, so it should contain EVERY address that
has ever held a balance worth taking -- puzzle addresses, previously
found keys' addresses, and any external lists you feed it.

Sources merged (dedup automatic):
  * all 160 Bitcoin puzzle addresses (kpool/puzzle_addresses.json)
  * addresses in the pool ledger DB (found_keys table)
  * any extra files passed on the command line (same formats the
    worker's --watchlist accepts: base58 P2PKH or 40-hex hash160)

Usage:
  python tools/build_watchlist.py -o watchlist.txt [extra_files...]
  python -m kpool.scanworker ... --watchlist watchlist.txt --gpu
"""

import argparse
import hashlib
import json
import os
import sqlite3
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from kpool.scanworker import addr_to_hash160  # noqa: E402

PUZZLES = os.path.join(os.path.dirname(__file__), "..",
                       "kpool", "puzzle_addresses.json")


def add_addr(watch: set, s: str) -> bool:
    s = s.strip()
    if not s:
        return False
    if len(s) == 40 and all(c in "0123456789abcdefABCDEF" for c in s):
        watch.add(bytes.fromhex(s))
        return True
    h = addr_to_hash160(s)
    if h:
        watch.add(h)
        return True
    return False


def add_file(watch: set, path: str, what: str) -> int:
    n = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if add_addr(watch, line):
                n += 1
    print(f"[watch] {what}: +{n} from {path}")
    return n


def main():
    ap = argparse.ArgumentParser(prog="build_watchlist")
    ap.add_argument("-o", "--out", default="watchlist.txt")
    ap.add_argument("--db", default="ledger.db",
                    help="pool ledger sqlite path (found_keys addrs)")
    ap.add_argument("extra", nargs="*",
                    help="extra address/hash160 files to merge")
    args = ap.parse_args()

    watch = set()

    # 1) all puzzle addresses (pubkey-exposed ones matter most, but the
    #    unspent-balance scan covers address-only puzzles too)
    with open(PUZZLES, encoding="utf-8") as f:
        puzzles = json.load(f)
    n = 0
    for num, addr in puzzles.items():
        if add_addr(watch, addr):
            n += 1
    print(f"[watch] puzzles: {n}/{len(puzzles)} addresses")

    # 2) addresses of keys this pool already found (they may be
    #    re-funded / have change outputs worth watching)
    if os.path.exists(args.db):
        try:
            con = sqlite3.connect(args.db)
            rows = con.execute(
                "SELECT DISTINCT address FROM found_keys "
                "WHERE address IS NOT NULL").fetchall()
            con.close()
            for (addr,) in rows:
                add_addr(watch, addr)
            print(f"[watch] ledger found_keys: {len(rows)} addresses")
        except sqlite3.Error as e:
            print(f"[watch] ledger db unreadable ({e}); skipped")
    else:
        print(f"[watch] no ledger db at {args.db}; skipped")

    # 3) caller-supplied lists
    for path in args.extra:
        if os.path.exists(path):
            add_file(watch, path, "extra")
        else:
            print(f"[watch] missing file: {path}")

    with open(args.out, "w", encoding="utf-8") as f:
        for h in sorted(watch):
            f.write(h.hex() + "\n")
    print(f"[watch] wrote {len(watch):,} hash160s -> {args.out}")


if __name__ == "__main__":
    main()
