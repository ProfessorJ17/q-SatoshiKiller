"""Entry point: python -m kpool --puzzle 140 --port 17403"""

import argparse
import asyncio
import os

from . import puzzles
from .assigner import Assigner
from .crypto import is_valid_pubkey33
from .dpstore import DPStore
from .ledger import make_ledger
from .server import PoolServer
from .admin import AdminAPI
from .monitor import BalanceMonitor
from .sources import SourceRegistry
from .scanserver import ScanPoolServer
from .noncepool import NoncePoolServer, NonceSources
from .webpool import WebPoolServer, WebSources
from .controls import Controls


async def amain(args):
    ledger = make_ledger(args.ledger)
    controls = Controls(args.controls_file or "controls.json")
    on_solution = lambda k: print(f"[solution] privkey = {k:064x}")

    # -- kangaroo pools: one assigner+dpstore per pubkey-exposed puzzle ----
    pools = {}
    for n in puzzles.PUZZLES:
        p = puzzles.get_puzzle(n)
        pk = (bytes.fromhex(p["pubkey"]) if isinstance(p["pubkey"], str)
              else p["pubkey"])
        assert is_valid_pubkey33(pk), f"bad pubkey in registry #{n}"
        asg = Assigner(p, chunk_bits=args.chunk_bits,
                       window_bits=args.window_bits, dp_bits=args.dp_bits)
        pools[n] = {"puzzle": p, "assigner": asg,
                    "dpstore": DPStore(asg, pk, on_solution=on_solution)}
    puzzle = pools[args.puzzle]["puzzle"]
    pubkey = pools[args.puzzle]["puzzle"]["pubkey"]
    assigner = pools[args.puzzle]["assigner"]
    dpstore = pools[args.puzzle]["dpstore"]

    # -- balance monitor: puzzle addresses + (later) found-key addresses ----
    monitor = BalanceMonitor(interval=args.monitor_interval)

    def on_balance_change(label, address, old, new):
        print(f"[monitor] {label} {address}: {old} -> {new} sats")
        ledger.event("kangaroo", "monitor",
                     f"balance_change {address} {old}->{new}")
        if new == 0:
            # solved/swept address -- stop watching it
            monitor.remove(label)
            ledger.event("kangaroo", "monitor",
                         f"disabled_zero_balance {address}")

    monitor.on_change = on_balance_change
    # watch ALL 160 puzzle addresses; zero-balance ones auto-disable
    # (solved puzzles have no UTXO left)
    import json as _json
    paddr_path = os.path.join(os.path.dirname(__file__),
                              "puzzle_addresses.json")
    if os.path.exists(paddr_path):
        all_puzzles = _json.load(open(paddr_path))
        for n, addr in all_puzzles.items():
            monitor.add(f"puzzle#{n}", addr)
        print(f"[kpool] monitoring {len(all_puzzles)} puzzle addresses")
    else:
        for p in puzzles.PUZZLES.values():
            monitor.add(f"puzzle:{p['address'][:10]}", p["address"])
    monitor.start()

    # -- kangaroo pool server (all pubkey puzzles hosted; worker picks
    #    via WORK_REQ payload, empty = --puzzle default) -------------------
    server = PoolServer(puzzle, assigner, dpstore, ledger,
                        dp_bits=args.dp_bits, maintenance=args.maintenance,
                        pools=pools, default_puzzle=args.puzzle,
                        controls=controls)

    def _on_scan_hit(priv_hex, addr, sats, hid):
        print(f"[scanpool] HIT {addr} {sats} sats (found_key #{hid})")
        monitor.add(f"found:{hid}", addr)  # watch for new deposits

    # -- scan pool --------------------------------------------------------------
    scan_server = None
    scan_sources = None
    if args.scan_port:
        scan_sources = SourceRegistry(args.sources_file)
        scan_server = ScanPoolServer(ledger, scan_sources,
                                     unit_keys=args.scan_unit,
                                     on_hit=_on_scan_hit,
                                     controls=controls)

    # -- puzzle-sweep pool (address-only puzzles, literal ranges) --------------
    puzzle_server = None
    puzzle_sources = None
    if args.puzzle_scan_port:
        puzzle_sources = SourceRegistry(args.sources_file)
        for n, spec in puzzles.puzzle_scan_sources().items():
            puzzle_sources.add_source(n, spec["url"], spec["ranges"])
        # pool 3 ONLY serves pz-* sources -- keep pool 2's sources out
        puzzle_sources.sources = {
            k: v for k, v in puzzle_sources.sources.items()
            if k.startswith("pz-")}
        puzzle_server = ScanPoolServer(ledger, puzzle_sources,
                                       unit_keys=args.scan_unit,
                                       on_hit=_on_scan_hit,
                                       pool_name="puzzle",
                                       controls=controls)
        # deterministic per-source start offsets: pz-* ranges are huge
        # and every public sweeper starts at the bottom -- a hashed
        # start decorrelates our frontier. Coverage tracking is
        # unaffected (scanned_ranges records exact [start,end) units).
        import hashlib as _hl
        for _n in puzzle_sources.names():
            puzzle_server._cursors[_n] = int(
                _hl.sha256(_n.encode()).hexdigest()[:16], 16)

    # -- nonce pool (ECDSA k-reuse signature analysis) ---------------------------
    nonce_server = None
    nonce_sources = None
    if args.nonce_port:
        nonce_sources = NonceSources(args.nonce_sources_file
                                     or "nonce_sources.json")
        nonce_server = NoncePoolServer(ledger, nonce_sources,
                                       unit_addrs=args.nonce_unit,
                                       on_hit=_on_scan_hit,
                                       pool_name="nonce",
                                       controls=controls)

    # -- web pool (keyspace-directory site scraping) ------------------------------
    web_server = None
    web_sources = None
    if args.web_port:
        web_sources = WebSources(args.web_sources_file
                                 or "web_sources.json")
        web_server = WebPoolServer(ledger, web_sources,
                                   unit_pages=args.web_unit,
                                   on_hit=_on_scan_hit,
                                   controls=controls)

    await server.start(args.host, args.port,
                       tls_cert=args.tls_cert, tls_key=args.tls_key)
    print(f"[kpool] kangaroo pools #{','.join(map(str, pools))} "
          f"(default #{args.puzzle}) on {args.host}:{args.port} "
          f"(TLS={'on' if args.tls_cert else 'off'})")
    print(f"[kpool] ledger={args.ledger or os.environ.get('KPOOL_LEDGER','sqlite')}")

    def _catalog():
        return {
            "kangaroo": {str(n): True for n in pools},
            "scan": ({n: True for n in scan_sources.names()}
                     if scan_sources else {}),
            "puzzle": ({n: True for n in puzzle_sources.names()}
                       if puzzle_sources else {}),
            "nonce": ({n: True for n in nonce_sources.names()}
                      if nonce_sources else {}),
            "web": ({n: True for n in web_sources.names()}
                    if web_sources else {}),
            "hnp": {"nonce-hnp": True},
        }

    admin = AdminAPI(dpstore, ledger, host=args.admin_host,
                     port=args.admin_port, monitor=monitor,
                     controls=controls, catalog=_catalog)
    if args.admin_port:
        admin.start()

    servers = [server._server]
    if scan_server is not None:
        ssrv = await scan_server.start(args.host, args.scan_port)
        servers.append(ssrv)
        print(f"[kpool] scan pool on {args.host}:{args.scan_port} "
              f"(sources: {', '.join(scan_sources.names())})")
    if puzzle_server is not None:
        psrv = await puzzle_server.start(args.host, args.puzzle_scan_port)
        servers.append(psrv)
        print(f"[kpool] puzzle-sweep pool on {args.host}:{args.puzzle_scan_port} "
              f"({len(puzzle_sources.names())} pz-* sources)")
        # watch found-key addresses for NEW deposits after hits
        def watch_found():
            for fid, pool, ts, addr, amt, src, rev in ledger.found_keys():
                if addr:
                    monitor.add(f"found:{fid}", addr)
        watch_found()

    if args.nonce_port:
        nsrv = await nonce_server.start(args.host, args.nonce_port)
        servers.append(nsrv)
        print(f"[kpool] nonce pool on {args.host}:{args.nonce_port} "
              f"({len(nonce_sources.names())} address sources)")

    if args.web_port:
        wsrv = await web_server.start(args.host, args.web_port)
        servers.append(wsrv)
        print(f"[kpool] web pool on {args.host}:{args.web_port} "
              f"({len(web_sources.names())} site sources)")

    async with servers[0]:
        if len(servers) > 1:
            await asyncio.gather(*(s.serve_forever() for s in servers))
        else:
            await servers[0].serve_forever()


def main():
    ap = argparse.ArgumentParser(prog="kpool")
    ap.add_argument("--puzzle", type=int, required=True,
                    help="puzzle number (140/145/150/155/160)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=17403)
    ap.add_argument("--dp-bits", type=int, default=24)
    ap.add_argument("--chunk-bits", type=int, default=48)
    ap.add_argument("--window-bits", type=int, default=40)
    ap.add_argument("--ledger", default=None,
                    help="sqlite|firestore (default env KPOOL_LEDGER or sqlite)")
    ap.add_argument("--maintenance", action="store_true")
    ap.add_argument("--tls-cert", default=None)
    ap.add_argument("--tls-key", default=None)
    ap.add_argument("--admin-host", default="127.0.0.1")
    ap.add_argument("--admin-port", type=int, default=0,
                    help="0 disables admin API")
    ap.add_argument("--scan-port", type=int, default=0,
                    help="enable scan pool on this port (0=off)")
    ap.add_argument("--puzzle-scan-port", type=int, default=0,
                    help="enable address-only puzzle sweep pool (0=off)")
    ap.add_argument("--scan-unit", type=int, default=1 << 20,
                    help="keys per scan assignment unit")
    ap.add_argument("--sources-file", default=None,
                    help="JSON file with extra scan sources")
    ap.add_argument("--nonce-port", type=int, default=0,
                    help="enable nonce-reuse pool on this port (0=off)")
    ap.add_argument("--nonce-unit", type=int, default=25,
                    help="addresses per nonce assignment unit")
    ap.add_argument("--nonce-sources-file", default=None,
                    help="JSON file with nonce pool address sources")
    ap.add_argument("--web-port", type=int, default=0,
                    help="enable web-keyspace pool on this port (0=off)")
    ap.add_argument("--web-unit", type=int, default=10,
                    help="pages per web assignment unit")
    ap.add_argument("--web-sources-file", default=None,
                    help="JSON file with web pool site sources")
    ap.add_argument("--controls-file", default=None,
                    help="JSON file for pool on/off toggles "
                         "(default controls.json)")
    ap.add_argument("--monitor-interval", type=float, default=300.0,
                    help="seconds between balance checks")
    args = ap.parse_args()
    asyncio.run(amain(args))


if __name__ == "__main__":
    main()
