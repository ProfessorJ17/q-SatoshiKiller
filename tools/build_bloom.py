"""Build a BloomFilter file from an address dump.

Input: one address per line -- base58 P2PKH, bech32 P2WPKH, or 40-char hex
hash160 (same formats as watchlist.txt). P2SH/P2TR lines are skipped: a
P2PKH scan can never produce them.

Usage:
  python tools/build_bloom.py rich_addrs.txt -o bloom.bin [--bits-per-item 32]

Sizing: bits = lines x bits-per-item (lines include skipped types, so the
filter comes out slightly oversized -- harmless). 32 bits/item ~= 1e-7 FP.
50M addresses -> ~200 MB file.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from kpool.bloom import BloomFilter
from kpool.scanworker import addr_to_hash160


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("addrs", help="address file, one per line")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--bits-per-item", type=int, default=32)
    args = ap.parse_args()

    # pass 1: count candidate lines for sizing
    n = 0
    with open(args.addrs, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.strip():
                n += 1
    bf = BloomFilter.create(n, args.bits_per_item)
    print(f"[bloom] sizing: {n:,} lines x {args.bits_per_item} bits "
          f"= {bf.m_bits / 8 / 1e6:.0f} MB, k={bf.k}")

    added = skipped = 0
    with open(args.addrs, encoding="utf-8", errors="replace") as f:
        for ln, line in enumerate(f, 1):
            s = line.strip()
            if not s:
                continue
            if len(s) == 40 and all(c in "0123456789abcdefABCDEF"
                                    for c in s):
                h = bytes.fromhex(s)
            else:
                h = addr_to_hash160(s)
            if h is None:
                skipped += 1
                continue
            bf.add(h)
            added += 1
            if added % 5_000_000 == 0:
                print(f"[bloom] {added:,} added...", flush=True)

    bf.save(args.out)
    size_mb = os.path.getsize(args.out) / 1e6
    print(f"[bloom] wrote {args.out}: {added:,} hash160s, "
          f"{skipped:,} skipped, {size_mb:.0f} MB")


if __name__ == "__main__":
    main()
