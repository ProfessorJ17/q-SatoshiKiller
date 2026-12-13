"""Input-space forensics: analyze ACTUAL private key values for structure.

Reads weakkeys.jsonl (from tools/build_weakkeys.py) and reports, per
source group:

  bitlen      histogram of bit lengths in 32-bit buckets vs uniform
  posdec      position deciles (k / n) -- count z-scores vs uniform
  leadzero    fraction of keys with >=1 leading 0x00 byte (geom p=1/256)
  ascii       fraction of key bytes in printable ASCII 0x20-0x7E
              (uniform expects 95/256 = 37.1%; text-derived keys exceed)
  topbyte     most common first-byte values (vanity/ASCII/zero bias)

Uniform baselines are analytic -- a 'signal' flag means observed deviates
far beyond binomial noise for that sample size.
"""
import json
import math
import os
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from kpool import crypto

N = crypto.N
NL = N.bit_length()          # 256


def bitlen_bucket(bl):
    return min(bl // 32, 7)   # 0:1-32 ... 7:225-256


def analyze(keys):
    n = len(keys)
    out = {"n": n}
    # bit lengths
    buckets = Counter(bitlen_bucket(k.bit_length()) for k in keys)
    out["bitlen"] = [buckets.get(i, 0) for i in range(8)]
    # position deciles
    dec = Counter(min(int(k / N * 10), 9) for k in keys)
    out["decile"] = [dec.get(i, 0) for i in range(10)]
    # leading zero bytes
    lz = 0
    ascii_bytes = 0
    total_bytes = 0
    topbytes = Counter()
    for k in keys:
        b = k.to_bytes(32, "big")
        topbytes[b[0]] += 1
        i = 0
        while i < 32 and b[i] == 0:
            i += 1
        if i:
            lz += 1
        ascii_bytes += sum(1 for x in b if 0x20 <= x <= 0x7E)
        total_bytes += 32
    out["leadzero"] = lz
    out["ascii_frac"] = ascii_bytes / total_bytes if total_bytes else 0
    out["topbytes"] = topbytes.most_common(5)
    return out


def flag_z(obs, exp, n):
    if exp <= 0:
        return ""
    z = (obs - exp) / math.sqrt(exp)
    return f"z={z:+.1f}" + ("  <<<" if abs(z) > 4 else "")


def main(path="weakkeys.jsonl"):
    groups = defaultdict(list)
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            groups[r["source"]].append(int(r["privkey_hex"], 16))

    print(f"{'source':24s} {'n':>8} | bitlen buckets (0=1-32b .. 7=225-256b)")
    print("-" * 100)
    for src in sorted(groups):
        keys = groups[src]
        a = analyze(keys)
        n = a["n"]
        # uniform bitlen expectation per 32-bit bucket ~ n/8 except edges
        bl = " ".join(f"{c:>7,}" for c in a["bitlen"])
        print(f"{src:24s} {n:>8,} | {bl}")
        # decile z-scores (compact: max |z|)
        exp = n / 10
        zs = [(a['decile'][i] - exp) / math.sqrt(exp) for i in range(10)]
        mx = max(zs, key=abs)
        print(f"{'':24s} {'':>8} | decile max|z|={abs(mx):.1f} "
              f"(band {zs.index(mx) * 10}-{zs.index(mx) * 10 + 10}%)  "
              f"leadzero={a['leadzero'] / n * 100:.2f}% "
              f"(exp {100 / 256:.2f}%)  ascii={a['ascii_frac'] * 100:.1f}% "
              f"(exp 37.1%)")
        tb = ", ".join(f"0x{x:02x}:{c}" for x, c in a["topbytes"][:3])
        print(f"{'':24s} {'':>8} | top bytes: {tb}")
        print()


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "weakkeys.jsonl")
