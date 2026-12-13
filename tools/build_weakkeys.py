"""Build a known/derivable weak-private-key dataset (input-space forensics).

Sources (each record: {"source": ..., "privkey_hex": ..., "meta": ...}):
  puzzle        solved Bitcoin-puzzle keys (public, from puzzle_keys.txt)
  brainwallet   SHA256(passphrase) for CONFIRMED compromised passphrases
                scraped from allprivatekeys.com (had on-chain balance)
  brainwallet_candidates
                SHA256() of SecLists 10k-most-common passwords -- the
                candidate input space, not confirmed hits
  seq_small     literal integers 1..100000 (privatekeys.pw territory)
  gen_mt32      sample of pat-mt32 outputs (Milk Sad input structure)
  gen_srand     sample of pat-srand outputs (srand(time) structure)
  gen_hex       the pat-hex patterned-key table

Output: weakkeys.jsonl
"""
import hashlib
import json
import os
import random
import sys
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from kpool import crypto
from kpool.patterns import HexPatGen, Mt32Gen, SrandGen, _priv_from_bytes

N = crypto.N
OUT = os.path.join(os.path.dirname(__file__), "..", "weakkeys.jsonl")

# confirmed compromised brainwallet passphrases (allprivatekeys.com,
# pages 0-3 -- each had a real on-chain balance when listed)
BRAINWALLETS = [
    "tom", "the", "peter", "god", "car", "password1",
    "password", "sex", "bob", "dog", "cat", "wallet",
    "Bitcoin", "Password1", "frog", "free", "Money", "cookie",
    "sarah", "tree", "Rob", "freemoney", "cool1", "Money2",
]

SECLISTS_URL = ("https://raw.githubusercontent.com/danielmiessler/SecLists/"
                "master/Passwords/Common-Credentials/10k-most-common.txt")


def emit(f, source, priv_int, meta=None):
    f.write(json.dumps({"source": source,
                        "privkey_hex": f"{priv_int:064x}",
                        "meta": meta or {}}) + "\n")


def main():
    rnd = random.Random(0xC0FFEE)
    n_out = {"puzzle": 0, "brainwallet": 0, "brainwallet_candidates": 0,
             "seq_small": 0, "gen_mt32": 0, "gen_srand": 0, "gen_hex": 0}

    with open(OUT, "w") as f:
        # -- solved puzzle keys -------------------------------------------
        pf = os.path.join(os.path.dirname(__file__), "..", "puzzle_keys.txt")
        if os.path.exists(pf):
            for line in open(pf, encoding="utf-8", errors="replace"):
                parts = [p.strip() for p in line.split("|")]
                if "SOLVED" not in parts:
                    continue
                for p in reversed(parts):
                    if len(p) == 64 and all(c in "0123456789abcdef"
                                            for c in p):
                        k = int(p, 16)
                        emit(f, "puzzle", k, {"bits": k.bit_length()})
                        n_out["puzzle"] += 1
                        break

        # -- confirmed brainwallets ----------------------------------------
        for w in BRAINWALLETS:
            k = _priv_from_bytes(hashlib.sha256(w.encode()).digest())
            emit(f, "brainwallet", k, {"passphrase": w})
            n_out["brainwallet"] += 1

        # -- sequential small keys -----------------------------------------
        for k in range(1, 100001):
            emit(f, "seq_small", k)
            n_out["seq_small"] += 1

        # -- generator-structure samples ------------------------------------
        mt = Mt32Gen()
        seeds = rnd.sample(range(1 << 32), 200_000)
        for s in seeds:
            emit(f, "gen_mt32", mt.candidate(s), {"seed": s})
            n_out["gen_mt32"] += 1

        sr = SrandGen()
        space = sr.space()
        for i in rnd.sample(range(space), 200_000):
            emit(f, "gen_srand", sr.candidate(i), {"index": i})
            n_out["gen_srand"] += 1

        hx = HexPatGen()
        for i in range(hx.space()):
            emit(f, "gen_hex", hx.candidate(i), {"index": i})
            n_out["gen_hex"] += 1

        # -- brainwallet candidate space (SecLists 10k) --------------------
        try:
            data = urllib.request.urlopen(SECLISTS_URL, timeout=30).read()
            words = [w.strip() for w in
                     data.decode("utf-8", "replace").splitlines() if w.strip()]
        except Exception as e:
            print(f"[weakkeys] seclists fetch failed: {e}")
            words = []
        for w in words[:10_000]:
            k = _priv_from_bytes(hashlib.sha256(w.encode()).digest())
            emit(f, "brainwallet_candidates", k)
            n_out["brainwallet_candidates"] += 1

    print(f"[weakkeys] wrote {OUT}")
    for k, v in n_out.items():
        print(f"  {k:24s} {v:>8,}")


if __name__ == "__main__":
    main()
