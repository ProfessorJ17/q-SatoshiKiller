"""Analyze whether rich Bitcoin addresses cluster in hash-space bands.

For every address we extract its 160-bit hash value:
  P2PKH (1...)   -> payload hash160
  P2SH  (3...)   -> script hash160 (same width, same uniform distribution)
  P2WPKH (bc1q)  -> 20-byte witness program (= hash160 of compressed pub)
  P2WSH/P2TR     -> skipped (32-byte programs, different metric)

position = hash / 2^160 in [0,1).  We bucket into BANDS deciles and report
count + total BTC per band vs the uniform expectation.

Usage: python tools/analyze_rich_bands.py [bands]
"""
import csv
import hashlib
import json
import sys
from collections import defaultdict

sys.path.insert(0, ".")
from kpool.scanworker import bech32_decode

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def addr_hash160_any(addr: str):
    """Any address -> 20-byte hash value for positional analysis, or None."""
    s = addr.strip()
    if s.lower().startswith("bc1"):
        dec = bech32_decode(s)
        if not dec:
            return None
        witver, prog = dec
        if witver == 0 and len(prog) == 20:
            return prog
        return None
    if any(ch not in _B58 for ch in s):
        return None
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    pad = len(s) - len(s.lstrip("1"))
    raw = b"\x00" * pad + b
    if len(raw) != 25:
        return None
    payload, ck = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != ck:
        return None
    if payload[0] not in (0x00, 0x05):
        return None
    return payload[1:21]


def load(path):
    rows = []
    with open(path) as f:
        for r in csv.DictReader(f):
            rows.append((int(r["rank"]), r["address"], int(r["balance_btc"])))
    return rows


def band_stats(rows, nbands):
    bands = defaultdict(lambda: [0, 0])
    skipped = 0
    for _, addr, bal in rows:
        h = addr_hash160_any(addr)
        if h is None:
            skipped += 1
            continue
        pos = int.from_bytes(h, "big") / (1 << 160)
        b = min(int(pos * nbands), nbands - 1)
        bands[b][0] += 1
        bands[b][1] += bal
    return bands, skipped


def zscores(bands, nbands):
    n = sum(v[0] for v in bands.values())
    exp = n / nbands
    return {b: (bands[b][0] - exp) / (exp ** 0.5) for b in range(nbands)}


def main():
    nbands = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    print(f"bands: {nbands} ({100 // nbands}% each)\n")

    # ---- per-dataset table ----
    all_z = {}
    for name in ("rich1000", "rich5000", "rich10000"):
        rows = load(f"{name}.csv")
        bands, skipped = band_stats(rows, nbands)
        z = zscores(bands, nbands)
        all_z[name] = z
        total_btc = sum(v[1] for v in bands.values())
        print(f"--- {name}: {sum(v[0] for v in bands.values())} decoded, "
              f"{skipped} skipped (P2TR/P2WSH) ---")
        for b in range(nbands):
            cnt, btc = bands[b]
            print(f"{name:>10} {b * 100 // nbands:>5}-{(b + 1) * 100 // nbands:<3}%"
                  f"{cnt:>7} {z[b]:>+8.2f} {btc:>12,} "
                  f"{100 * btc / total_btc:>5.1f}%")
        print()

    # ---- cross-dataset overlap: which zones are hot in ALL THREE? ----
    print("=" * 78)
    print("CROSS-DATASET ZONES  (ranked by mean z-score across 1000/5000/10000)")
    print("=" * 78)
    print(f"{'zone':>11} {'z@1000':>8} {'z@5000':>8} {'z@10000':>9} "
          f"{'mean z':>8} {'hot in all 3?':>14}")
    ranked = []
    for b in range(nbands):
        zs = [all_z[n][b] for n in ("rich1000", "rich5000", "rich10000")]
        mean_z = sum(zs) / len(zs)
        hot_all = all(z > 0 for z in zs)
        ranked.append((mean_z, b, zs, hot_all))
    ranked.sort(reverse=True)
    for mean_z, b, zs, hot_all in ranked[:10]:
        lo, hi = b * 100 // nbands, (b + 1) * 100 // nbands
        print(f"{lo:>3}-{hi:<3}%     {zs[0]:>+8.2f} {zs[1]:>+8.2f} {zs[2]:>+9.2f} "
              f"{mean_z:>+8.2f} {'YES' if hot_all else 'no':>14}")
    n_hot = sum(1 for _, _, _, h in ranked if h)
    print(f"\nzones positive in all 3 datasets: {n_hot}/{nbands} "
          f"(chance alone predicts ~{nbands / 8:.1f})")

    # consistency check: correlation of z-scores between datasets
    def corr(a, b):
        ma, mb = sum(a) / len(a), sum(b) / len(b)
        num = sum((x - ma) * (y - mb) for x, y in zip(a, b))
        den = (sum((x - ma) ** 2 for x in a) * sum((y - mb) ** 2 for y in b)) ** 0.5
        return num / den if den else 0.0
    names = ("rich1000", "rich5000", "rich10000")
    for i in range(3):
        for j in range(i + 1, 3):
            c = corr([all_z[names[i]][b] for b in range(nbands)],
                     [all_z[names[j]][b] for b in range(nbands)])
            print(f"z-correlation {names[i]} vs {names[j]}: {c:+.3f} "
                  f"(0 = independent noise, >0.5 would suggest real signal)")


if __name__ == "__main__":
    main()
