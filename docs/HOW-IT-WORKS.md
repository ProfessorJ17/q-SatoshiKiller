# How kpool works — Pool 1 (kangaroo) & Pool 2 (scan)

One server process (`python -m kpool`) runs **two independent pools** on two
ports, sharing one ledger, one monitor, and one admin API:

| Pool | Port | Protocol | Credit unit | Goal |
|---|---|---|---|---|
| **1 — kangaroo** | 17403 | JLP binary (collider) | accepted DPs | solve Bitcoin puzzles #140–#160 |
| **2 — scan** | 17410 | JSON-lines TCP | keys scanned | find *any* weak-key-derived funded address |

Current live endpoints are the ngrok tunnels listed in `docs/index.html`
(kangaroo TCP, scan TCP) and `docs/dashboard.html` (`ADMIN_API`).

---

## Pool 1 — the kangaroo pool (Pollard's kangaroo, distributed)

**Target:** Bitcoin "puzzle" transactions — addresses whose private keys are
known to lie in a bounded interval `[2^(n-1), 2^n − 1]` and whose **public
key is published**. Because the pubkey is known, this is an ECDLP in a
*bounded* interval — solvable in ~`2^(n/2)` group operations by Pollard's
kangaroo algorithm instead of ~`2^n`.

### The math (why two kangaroo "herds")

- **Tame kangaroo** starts at a *known* scalar `t0` inside the puzzle range
  and jumps pseudorandomly forward: `T = (t0 + d_t)·G`. Its position `d_t`
  is known to the server.
- **Wild kangaroo** starts at the *unknown* key: `W = (k + w0 + d_w)·G`,
  i.e. it walks relative to the target public key `Q = k·G`. The server
  knows `w0` (the assigned offset) but not `k`.
- Both herds jump with the same deterministic step function, so their
  paths eventually **collide** — land on the same curve point. A collision
  gives `t0 + d_t = k + w0 + d_w (mod n)` → `k = t0 + d_t − w0 − d_w`.

Because DPs (distinguished points) only carry the **X coordinate** of the
collision candidate, the server tries both Y-parities and sign conventions
and **verifies the recovered key by scalar-multiplying G and comparing to
the target pubkey** — a wrong guess simply fails verification.

### Work assignment (`assigner.py`)

The puzzle range is sliced into large **chunks** (~2^48 keys). Inside a
chunk, each worker gets:

- exactly **one side** — `KANG_TAME_ONLY` or `KANG_WILD_ONLY` (alternated
  per connection so herds stay balanced; a worker never sees both sides,
  which is the anti-cheat property)
- a disjoint **offset window** (~2^40) inside the chunk
- a `work_id` binding all its DPs to that assignment

Kangaroo cost is ~√W regardless of slicing, so chunks exist for attestation
and reconnect-reissue, not coverage ordering.

### Wire protocol (`jlp.py`, `server.py`)

Binary protocol, magic `KANG`, little-endian header `<4sBBH>`:

```
AUTH (worker name, timestamp, nonce)  → AUTH_OK / AUTH_FAIL
WORK_REQ                            → WORK_ASN (pubkey, range, dp_bits,
                                       work_id, kangaroo_type, offsets)
DP_BATCH_V2/V3  (worker → server)   → DP_ACK (accepted count)
STATS_REQ / PING / SOLUTION / MAINTENANCE / MSG_ERROR
```

Anti-cheat on connect and ingest:

- AUTH payload timestamp skew ≤ 30 s, nonce replay window (100k)
- protocol version floor (≥3, v4 current)
- every DP must match the worker's **live** `work_id` and the assigned
  kangaroo **side** (type byte must equal TAME/WILD as assigned)
- per-(worker, work_id) sliding sequence window — replays >1024 behind
  the high-water mark are dropped
- `dp_bits` sanity (leading-zero count on the X coordinate)
- invalid-DP rate tracking → escalating IP bans (1h → permanent)

### DP ingestion & collision (`dpstore.py`)

DPs are stored in a hash map keyed by the 32-byte X coordinate,
`{"tame": [...], "wild": [...]}`. On each insert the opposite-side bucket
is checked; a same-X tame+wild pair triggers `crypto.recover_key`, which
tries the sign/base combinations and verifies against the target pubkey.
On success: `SOLUTION` is pushed to **every** connected worker, the key is
recorded in the ledger, and the balance monitor starts watching the address.

### Credit

Every **accepted** DP credits 1 unit to the worker (rejected/malformed DPs
credit nothing — that's the anti-cheat). Leaderboard "DPs" column = total
accepted DPs.

---

## Pool 2 — the scan pool (weak-key / low-entropy search)

**Goal:** find private keys that were *generated badly* — brainwallets,
`SHA256(passphrase)`, broken PRNGs, sequential/pattern keys — whose
resulting address still holds BTC. Unlike Pool 1 there is **no pubkey**;
the only check is `hash160(k·G)` against a watchlist + on-chain balance.

### Sources (`sources.py`)

A *source* is a named set of integer ranges `[start, end)`. Two families:

**Literal-key sources** — the integer *is* the private key:

- `seq-low`: `[1, 2^32)` — classic sequential sweep (**exhausted** by the GPU)
- `seq-high`: `[2^32, 2^36)` — literal continuation for the GPU worker

**Pattern sources (`pat-*`)** — the integer is a **generator index**, not
a key. `kpool/patterns.py` maps index → candidate privkey:

| Source | Index space | Generator |
|---|---|---|
| `pat-hex` | 65,608 | byte/two-byte repeats, famous constants (`deadbeef`, `8badf00d`…), ASCII keys + SHA256 brainwallets |
| `pat-mt32` | ~21.5B | `std::mt19937` seeded with a 32-bit value → 32 bytes, ×5 extraction variants (Milk Sad / `bx seed` / Trust-Wallet-class flaw) |
| `pat-srand` | 2,145,830,400 | `srand(time)` LCGs (MSVC `214013`, POSIX `1103515245`) × 2 extractions × timestamps 2009→2026 |
| `pat-bip39-mt32` | ~42.9B | 32-bit MT seed → 128-bit entropy → 12-word BIP39 mnemonic → BIP32 `m/44'/0'/0'/0/0` **and** `m/84'/0'/0'/0/0` (CVE-2023-31290 Trust Wallet class; BIP39/BIP32 verified against official vectors) |
| `pat-pass-*` | words × 61 | wordlist line × mutations (identity/capitalize/leet/23 numeric+symbol suffixes/reversals/bitcoin affixes) → `SHA256` → key. `pat-pass-rockyou` = 13,924,930 words × 61 = **849,420,730** |

`sources.json` can add more `pat-pass-<name>` sources for other wordlists.

### Assignment & no-double-scan (`scanserver.py`, `ledger.scanned_ranges`)

Workers speak JSON-lines: `hello → work{source} → assignment{start,end}
→ unit_done{start,end,source} → credited`. The server:

- keeps every scanned interval per source in `scanned_ranges` (sqlite)
- `next_assignment` subtracts scanned intervals from the source ranges and
  hands out the next gap (rotating cursor so concurrent workers spread out)
- **only marks a range scanned on `unit_done`** — a dropped connection
  just gets the unit reassigned; nothing is lost or double-credited
- pattern workers send their `source` explicitly because all `pat-*`
  spaces overlap `[0, N)` — containment guessing misattributed units
  (fixed earlier)

### Hit pipeline — server-validated, ungameable

Worker finds a candidate whose `hash160` matches the watchlist → sends
`{"op":"hit","privkey_hex":...}`. The **server** then:

1. rejects malformed/out-of-range/already-recorded keys
2. derives **both** compressed and uncompressed pubkeys → P2PKH addresses
   (P2WPKH watchlist entries share the compressed hash160, so segwit is
   covered for free)
3. checks each address's **actual on-chain balance** via the monitor's
   balance function — a watchlist/Bloom false positive or a fabricated
   key gets `hit_result ok:false, "no unspent balance"`
4. only on a real balance: records `found_keys`, notifies all workers
   (`hit_notice`, no key material), starts watching the address

Watchlist matching on the worker is a **prefilter only** — recall comes
from watchlist size, correctness comes from the server.

### Watchlist & Bloom filter

- `watchlist.txt`: 889 hash160s — Bitcoin puzzles + top-~1000 rich
  addresses (P2PKH + bech32 P2WPKH decoded)
- `--bloom bloom.bin`: `kpool/bloom.py` mmap'd Bloom filter (~32 bits/item,
  ~200 MB for 50M addresses, ~1e-7 FP rate) built by
  `tools/build_bloom.py` — the path to a full funded-address dump
- GPU kernel still requires the plain watchlist file

### Worker modes (`scanworker.py`)

```
# literal keys (seq-low / seq-high), CPU or GPU
python -m kpool.scanworker --pool HOST:17410 --worker BTC_ADDR \
    --gpu --watchlist watchlist.txt            # ~0.8M keys/s on GTX 1050 Ti

# pattern index space
python -m kpool.scanworker --pool HOST:17410 --worker BTC_ADDR \
    --pattern srand --workers 2 --watchlist watchlist.txt
python -m kpool.scanworker --pool HOST:17410 --worker BTC_ADDR \
    --pattern pass --wordlist rockyou.txt --workers 4 --watchlist watchlist.txt
```

- `--workers N` = N spawned chunk processes per unit (pattern gen is
  CPU-bound; `PassphraseGen` uses a memory-lean byte-offset load so 4
  spawned workers fit in RAM)
- literal workers **exclude `pat-*` sources** — scanning generator index
  space as literal keys would falsely mark pattern coverage done
  (this bug was found and repaired; bogus marks deleted)
- workers **auto-reconnect** on server restart; in-flight units are simply
  reassigned

---

## Shared: ledger, rewards, monitor, admin

**Ledger** (`ledger.py`, sqlite `ledger.db`): tables `workers`, `events`,
`hits`, `found_keys`, `scanned_ranges`. Two counters per worker:
`units` (all-time) and `period_units` (since last hit in that pool).

**Reward rule:** when a hit lands, only workers **active since the previous
hit** share the cut, proportional to `period_units`; then `period_units`
is zeroed pool-wide. So each hit's prize is split among exactly the workers
who did the work that found it — no freeloading on lifetime totals.

**Balance monitor** (`monitor.py`): polls mempool/API balances for all
puzzle addresses + every `found_keys` address every 5 min; zero-balance
targets auto-disable. This is also the balance oracle the scan pool's hit
validation uses.

**Admin API** (`admin.py`, port 8080): bearer `KPOOL_ADMIN_TOKEN` or a
Firebase ID token whose email ∈ `KPOOL_ADMIN_EMAILS`. `/admin/leaderboard`
is public (it's what the dashboard boards read); everything else —
found_keys, hits+shares, reveal endpoints — is auth-gated, and key reveals
are audit-logged. CORS allows the dashboard origin plus the
`ngrok-skip-browser-warning` header the free tunnel requires.

**Dashboard** (`docs/dashboard.html` + `web/index.html`): Firebase login
(Google or email), unique name/payout/mining addresses via `claims` docs,
live boards from the admin API, admin panel for the pool owner.
