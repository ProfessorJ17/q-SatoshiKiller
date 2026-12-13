"""Compare count-based vs BTC-based band hotness across rich datasets.

For each 10% hash-space band and each dataset (top1000/5000/10000):
  - count z-score  (addresses vs uniform expectation)
  - BTC share %    (balance vs uniform 10%)

A band 'emerges' only if BOTH metrics are above uniform in ALL THREE
datasets -- nested subsets alone can fake consistency, so we also report
how many datasets agree on each metric independently.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from analyze_rich_bands import load, band_stats, zscores

NAMES = ("rich1000", "rich5000", "rich10000")


def main():
    data = {}
    for name in NAMES:
        rows = load(f"{name}.csv")
        bands, _ = band_stats(rows, 10)
        data[name] = (zscores(bands, 10),
                      {b: bands[b][1] / sum(v[1] for v in bands.values()) * 100
                       for b in range(10)})

    print(f"{'band':>9} | {'cnt-z @1k/5k/10k':>18} | {'BTC% @1k/5k/10k':>18}"
          f" | {'cnt+':>4} {'btc+':>4} {'both':>4}  verdict")
    print("-" * 100)
    scored = []
    for b in range(10):
        zs = [data[n][0][b] for n in NAMES]
        bp = [data[n][1][b] for n in NAMES]
        cnt_pos = sum(z > 0 for z in zs)
        btc_pos = sum(p > 10 for p in bp)
        both_pos = sum(zs[i] > 0 and bp[i] > 10 for i in range(3))
        scored.append((both_pos, cnt_pos + btc_pos, b, zs, bp))
    scored.sort(key=lambda t: (-t[0], -t[1]))
    for both_pos, _, b, zs, bp in scored:
        lo, hi = b * 10, (b + 1) * 10
        cnt_pos = sum(z > 0 for z in zs)
        btc_pos = sum(p > 10 for p in bp)
        zstr = "/".join(f"{z:+.1f}" for z in zs)
        pstr = "/".join(f"{p:.1f}" for p in bp)
        verdict = ("EMERGES" if both_pos == 3 else
                   "partial" if both_pos == 2 else "noise")
        print(f"{lo:>3}-{hi:<3}%   | {zstr:>18} | {pstr:>18}"
              f" | {cnt_pos:>4} {btc_pos:>4} {both_pos:>4}  {verdict}")

    # do count-z and BTC-excess track each other at all?
    xs, ys = [], []
    for n in NAMES:
        for b in range(10):
            xs.append(data[n][0][b])
            ys.append(data[n][1][b] - 10)
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den = (sum((x - mx) ** 2 for x in xs)
           * sum((y - my) ** 2 for y in ys)) ** 0.5
    print(f"\ncount-z vs BTC-excess correlation over 30 cells: "
          f"{num / den:+.3f} (|r|>0.4 would hint the metrics agree)")


if __name__ == "__main__":
    main()
