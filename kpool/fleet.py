r"""Phase-driven scan fleet manager.

Watches controls.json for the scan pool's "phase" (set via the dashboard
or /admin/controls) and keeps --workers N scanworker processes pinned to
whatever source is currently phased. When a source finishes, the server
auto-archives it and advances the phase; this script notices and moves
the fleet to the next source automatically -- "one type at a time until
finished, then the next".

Pattern workers can't switch generator kinds in-process, so on a phase
change the old workers are terminated (they'd exit on their own anyway
when refused work) and fresh ones are spawned for the new source.

Usage (from C:\pzlab\kpool):
    python -m kpool.fleet --workers 3
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PKG_ROOT = os.path.dirname(HERE)          # C:\pzlab\kpool
WORKER = "bc1qld82gvx8jwxc8mxmr49wnucnsf0naykc6ykw32"
SCAN_ADDR = ("127.0.0.1", 17410)

# server source name -> (pattern kind, needs wordlist)
SOURCE_KINDS = {
    "pat-mt32": ("mt32", False),
    "pat-srand": ("srand", False),
    "pat-hex": ("hex", False),
    "pat-lcg": ("lcg", False),
    "pat-xorshift": ("xorshift", False),
    "pat-java": ("java", False),
    "pat-glibc": ("glibc", False),
    "pat-mwc": ("mwc", False),
    "pat-pad32": ("pad32", False),
    "pat-bip39weak": ("bip39weak", False),
    "pat-bip39seq": ("bip39seq", False),
    "pat-dev": ("dev", False),
    "pat-bip39-mt32": ("bip39mt", False),
    "pat-pass-rockyou": ("pass", True),
    "pat-bip39pass-rockyou": ("bip39pass", True),
    "pat-kdf-rockyou": ("kdf", True),
}


def read_phase():
    try:
        with open(os.path.join(PKG_ROOT, "controls.json")) as f:
            return (json.load(f).get("meta") or {}).get("scan")
    except Exception:
        return None


def poke_server():
    """One sources request forces _source_status -> archive check +
    phase advance, even with no workers connected."""
    try:
        s = socket.create_connection(SCAN_ADDR, timeout=5)
        f = s.makefile("rw")
        f.write(json.dumps({"op": "hello", "worker": "fleet-poke"}) + "\n")
        f.flush()
        f.readline()
        f.write(json.dumps({"op": "sources"}) + "\n")
        f.flush()
        f.readline()
        s.close()
    except Exception:
        pass


def spawn(source: str, kind: str, wordlist: bool):
    args = [sys.executable, "-u", "-m", "kpool.scanworker",
            "--pool", f"{SCAN_ADDR[0]}:{SCAN_ADDR[1]}",
            "--worker", WORKER,
            "--pattern", kind,
            "--source", source,
            "--watchlist", "watchlist.txt",
            "--workers", "1"]
    if wordlist:
        args += ["--wordlist", "rockyou.txt"]
    return subprocess.Popen(args, cwd=PKG_ROOT,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=3,
                    help="scanworker processes per phase source")
    ap.add_argument("--interval", type=float, default=20.0)
    args = ap.parse_args()

    kids = {}          # source -> [Popen]
    cur = None
    print(f"[fleet] watching scan phase; {args.workers} workers per source",
          flush=True)
    while True:
        poke_server()
        phase = read_phase()
        if phase != cur:
            for p in kids.get(cur, []):
                try:
                    p.terminate()
                except Exception:
                    pass
            kids = {}
            cur = phase
            print(f"[fleet] phase -> {phase or '(none)'}", flush=True)
        if cur and cur in SOURCE_KINDS and cur.startswith("pat-"):
            kind, wl = SOURCE_KINDS[cur]
            live = [p for p in kids.get(cur, []) if p.poll() is None]
            kids[cur] = live
            while len(live) < args.workers:
                live.append(spawn(cur, kind, wl))
                print(f"[fleet] spawned worker on {cur}", flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
