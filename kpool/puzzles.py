"""Puzzle registry: pubkey-exposed Bitcoin puzzles usable with kangaroo.

Ranges follow the puzzle construction: puzzle N key in [2^(N-1), 2^N - 1].
Pubkeys/addresses taken from the pzsolve built-in database (verified
against an independent reference by that project). Always re-check balances
on-chain before running a long campaign.
"""

PUZZLES = {
    140: {
        "address": "1QKBaU6WAeycb3DbKbLBkX7vJiaS8r42Xo",
        "pubkey": "031f6a332d3c5c4f2de2378c012f429cd109ba07d69690c6c701b6bb87860d6640",
        "hash160": "ffbb35a7bb9bbe16c1aa2534f7ff11d59c8e3d1a",
    },
    145: {
        "address": "19GpszRNUej5yYqxXoLnbZWKew3KdVLkXg",
        "pubkey": "03afdda497369e219a2c1c369954a930e4d3740968e5e4352475bcffce3140dae5",
        "hash160": None,
    },
    150: {
        "address": "1MUJSJYtGPVGkBCTqGspnxyHahpt5Te8jy",
        "pubkey": "03137807790ea7dc6e97901c2bc87411f45ed74a5629315c4e4b03a0a102250c49",
        "hash160": None,
    },
    155: {
        "address": "1AoeP37TmHdFh8uN72fu9AqgtLrUwcv2wJ",
        "pubkey": "035cd1854cae45391ca4ec428cc7e6c7d9984424b954209a8eea197b9e364c05f6",
        "hash160": None,
    },
    160: {
        "address": "1NBC8uXJy1GiJ6drkiZa1WuKn51ps7EPTv",
        "pubkey": "02e0a8b039282faf6fe0fd769cfbc4b6b4cf8758ba68220eac420e32b91ddfa673",
        "hash160": None,
    },
}


def range_for(puzzle_n: int):
    lo = 1 << (puzzle_n - 1)
    hi = (1 << puzzle_n) - 1
    return lo, hi


def get_puzzle(n: int):
    p = PUZZLES[n]
    lo, hi = range_for(n)
    return {"n": n, "address": p["address"],
            "pubkey": bytes.fromhex(p["pubkey"]),
            "hash160": p.get("hash160"), "range_start": lo, "range_end": hi}


def address_only_puzzles() -> dict:
    """All registered puzzle addresses that have NO pubkey in PUZZLES --
    these can only be attacked by sequential key scanning (Pool 3),
    never by kangaroo. Returns {n: address}."""
    import json, os
    path = os.path.join(os.path.dirname(__file__),
                        "puzzle_addresses.json")
    all_addr = json.load(open(path))
    return {int(n): a for n, a in all_addr.items() if int(n) not in PUZZLES}


def address_map() -> dict:
    """{n: address} for all 160 puzzles from puzzle_addresses.json."""
    import json, os
    path = os.path.join(os.path.dirname(__file__),
                        "puzzle_addresses.json")
    return {int(n): a for n, a in json.load(open(path)).items()}


def status_map() -> dict:
    """{n: 'SOLVED'|'UNSOLVED'} parsed from puzzle_keys.txt.

    The file has one row per puzzle in order (row n = puzzle n) with the
    status in the third |-separated field. Looks in the cwd first (the
    file lives next to ledger.db), then the package dir."""
    import os
    here = os.path.dirname(__file__)
    candidates = [os.path.join(os.getcwd(), "puzzle_keys.txt"),
                  os.path.join(here, "..", "puzzle_keys.txt"),
                  os.path.join(here, "..", "..", "puzzle_keys.txt"),
                  os.path.join(here, "puzzle_keys.txt")]
    for path in candidates:
        if not os.path.exists(path):
            continue
        out = {}
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for i, line in enumerate(f, 1):
                    parts = [p.strip() for p in line.split("|")]
                    if len(parts) < 4:
                        continue
                    s = parts[3].upper()
                    out[i] = ("UNSOLVED" if "UNSOLVED" in s
                              else "SOLVED" if "SOLVED" in s else "?")
        except OSError:
            continue
        if len(out) >= 150:   # sanity: file covers ~all 160 puzzles
            return out
    return {}


def puzzle_scan_sources() -> dict:
    """Source-registry entries for Pool 3: one literal range per
    address-only puzzle, named pz-<n>, covering [2^(n-1), 2^n)."""
    out = {}
    for n, addr in sorted(address_only_puzzles().items()):
        lo, hi = range_for(n)
        out[f"pz-{n}"] = {
            "url": f"internal:puzzle#{n}-address-only {addr}",
            "ranges": [[str(lo), str(hi)]],
        }
    return out
