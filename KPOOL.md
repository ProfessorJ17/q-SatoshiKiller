# kpool — two-pool Bitcoin puzzle/weak-key operation

## Pool 1: kangaroo pool (puzzles #140–#160)

JLP-compatible distributed kangaroo pool. Workers run the `collider`
client; the server assigns tame/wild windows, collects distinguished
points, detects collisions, and recovers private keys — admin-only.

```powershell
cd C:\pzlab\kpool
$env:KPOOL_ADMIN_TOKEN = "<long random>"          # break-glass admin auth
$env:KPOOL_ADMIN_EMAILS = "moddarkrevolt@gmail.com" # dashboard admin panel
python -m kpool --puzzle 140 --port 17403 --scan-port 17410 --admin-port 8080
```

**Admin:** `moddarkrevolt@gmail.com`
Payout address: `bc1qld82gvx8jwxc8mxmr49wnucnsf0naykc6ykw32`

Worker: `collider --pool <host>:17403 --worker <btc-address>`

## Pool 2: sequential/weak-key scan pool (privatekeys.pw-style)

Scans private-key ranges for addresses with unspent balances — the same
territory sites like privatekeys.pw cover, but pooled with a proper
ledger and no double-scanning.

```powershell
# on the server (same command as above, --scan-port enables it)
# sources come from kpool/sources.py defaults + --sources-file extra.json

# worker (CPU, ~20k keys/s per process):
python -m kpool.scanworker --pool <host>:17410 --worker <btc-address> \
    --watchlist watchlist.txt [--source seq-low]

# worker (GPU, OpenCL -- ~9M keys/s on GTX 1050 Ti):
python -m kpool.scanworker --pool <host>:17410 --worker <btc-address> \
    --watchlist watchlist.txt --gpu

# whole fleet at once (1 GPU + N CPU windows):
.\tools\run_scan_workers.ps1 -Pool <host>:17410 -Worker <btc-address> -CpuWorkers 5

# build the watchlist (160 puzzle addrs + ledger found_keys + extras):
python tools\build_watchlist.py -o watchlist.txt [extra_addr_files...]
```

- `sources.json`/`--sources-file`: add ranges from any site
  (`{"sources":{"name":{"url":"...","ranges":[["start","end"]]}}}`).
- Scanned areas persist in `scanned_ranges` — never assigned twice,
  survives restarts.
- The worker only needs a **watchlist** of addresses-that-have-had-a-
  balance to test candidates against — `tools/build_watchlist.py`
  merges puzzle addresses, ledger found_keys, and any external dumps.
  Recall is the bottleneck: unlisted addresses are never reported.
  Hits are re-validated server-side: the server derives the address from
  the submitted privkey and checks the balance itself — workers cannot
  fake hits and never see each other's keys.

## Ledger & reward rule (both pools)

- Credit unit: kangaroo = accepted DPs; scan = keys scanned.
- On every hit, shares are snapshotted: **only workers active since the
  previous hit** (period_units > 0) split the cut, proportional to work
  done in that period. Period counters reset per pool on each hit.
- Found keys accumulate in `found_keys`/`hits` with address + amount_sats.
- Private keys are stored server-side only. Clients (Firebase dashboard,
  workers) can NEVER read them — Firestore rules deny `hits`,
  `found_keys`, `solutions`, `events`, `scanned_ranges` to all clients.
  Admin reveal: `POST /admin/found_keys/{id}/reveal` or
  `/admin/solutions/{id}/reveal` with `KPOOL_ADMIN_TOKEN` (audit-logged).

Admin auth accepts EITHER the bearer token OR a Firebase ID token whose
verified email is in `KPOOL_ADMIN_EMAILS` — the dashboard's admin panel
(Google/email login) uses the latter, so no secret lives in the webpage.
Set `ADMIN_API` in web/index.html if the admin port isn't reachable at
127.0.0.1:8080 (e.g. via a second tunnel).

## Admin API (port 8080)

```
GET  /admin/health
GET  /admin/leaderboard?pool=kangaroo|scan
GET  /admin/solutions          # hit metadata, no keys
POST /admin/solutions/{id}/reveal
GET  /admin/found_keys         # scan finds, metadata only
POST /admin/found_keys/{id}/reveal
GET  /admin/hits               # per-hit reward shares {worker: fraction}
GET  /admin/monitor            # balance monitor snapshot
GET  /admin/stats
```

## Balance monitor

Watches **all 160 puzzle addresses** (from `puzzle_addresses.json`,
extracted from BTCPUZZLEINFO.txt) plus every found-key address. Polls
mempool.space every `--monitor-interval` seconds (default 5 min).
Addresses that hit 0 balance (solved/swept) are auto-disabled. New deposits
on found addresses are logged — and per the reward rule, the NEXT hit is
split only among workers active since the last one.

## Dashboard (web/index.html)

Firebase email/password **and Google** login. Users register BTC
address(es); leaderboard shows per-pool units, hits, and % share.
Deploy `firebase/firestore.rules` first.

## Exposure: Cloudflare

You do NOT need Cloudflare, but for anything beyond localhost it's the
easiest safe option: `cloudflared tunnel --url tcp://localhost:17403`
(free, no port forwarding, TLS handled). Alternatives: run behind nginx
+ Let's Encrypt, or Tailscale for a private pool. The JLP port also
supports native TLS via `--tls-cert/--tls-key`.

## Honest status

- Kangaroo pool: codec + algebra tested (16 tests); **live collider
  handshake still being verified** (build in progress).
- Scan pool: fully tested e2e (assignment, no-double-scan, server-side
  hit validation, fake-hit rejection).
- Scan worker is a Python reference (~5-15k keys/s single-thread) — fine
  for correctness, too slow for serious coverage; a C/Rust worker or GPU
  kernel is the production path.
- Watchlist acquisition is the real bottleneck for scan recall — the
  pool can't check balances for every derived address.

## Seedscan sources (low-entropy keys)

Pattern sources turn the scan protocol's integer ranges into GENERATOR
INDICES: index i maps to one candidate privkey via `kpool/patterns.py`.
Server stores/credits/validates identically -- no-double-scan preserved.

Built-in sources (auto-registered): `pat-mt32` (32-bit-seed MT19937,
Milk Sad class, 4.3G space), `pat-srand` (srand(time) LCG wallets,
2009-2016 x 2 PRNGs x 2 extractions), `pat-hex` (~65k patterned keys).

Custom passphrase source (space = lines x ~46 mutations):

    # sources.json
    {"sources": {"pat-pass-rockyou": {"url": "internal",
        "ranges": [["0", "<words x 46>"]]}}}

    python -m kpool.scanworker --pool HOST:PORT --worker ADDR \
        --pattern pass --wordlist rockyou.txt --source pat-pass-rockyou \
        --workers 6 --watchlist watchlist.txt

Huge watchlists: `python tools/build_bloom.py addrs.txt -o bloom.bin`
(~32 bits/item, ~1e-7 FP) then `--bloom bloom.bin` instead of
`--watchlist`. Bloom works on CPU paths (sequential + pattern); the GPU
kernel still needs the exact `--watchlist` file.

Rich-address analysis: `python tools/analyze_rich_bands.py [bands]`
tests whether funded addresses cluster in hash-space percent bands
(result: uniform -- no exploitable pattern).
