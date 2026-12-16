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

# server source name -> (pattern kind, wordlist file or None)
# pat-file-<name> sources map to kind "file" + keys-<name>.txt (see
# kpool/import_keys.py); anything not listed falls back to stripping
# "pat-" and taking the first dash segment as the kind.
SOURCE_KINDS = {
    "pat-mt32": ("mt32", None),
    "pat-srand": ("srand", None),
    "pat-hex": ("hex", None),
    "pat-lcg": ("lcg", None),
    "pat-xorshift": ("xorshift", None),
    "pat-java": ("java", None),
    "pat-java64": ("java64", None),
    "pat-glibc": ("glibc", None),
    "pat-mwc": ("mwc", None),
    "pat-pad32": ("pad32", None),
    "pat-bip39weak": ("bip39weak", None),
    "pat-bip39seq": ("bip39seq", None),
    "pat-dev": ("dev", None),
    "pat-bip39-mt32": ("bip39mt", None),
    "pat-pass-rockyou": ("pass", "rockyou.txt"),
    "pat-bip39pass-rockyou": ("bip39pass", "rockyou.txt"),
    "pat-kdf-rockyou": ("kdf", "rockyou.txt"),
    "pat-dsha-rockyou": ("dsha", "rockyou.txt"),
}


def source_spec(name: str):
    """-> (kind, wordlist_path_or_None) or None if not a pat- source."""
    if not name.startswith("pat-"):
        return None
    if name in SOURCE_KINDS:
        return SOURCE_KINDS[name]
    if name.startswith("pat-file-"):
        return ("file", f"keys-{name[len('pat-file-'):]}.txt")
    # generic fallback: pat-<kind> or pat-<kind>-<suffix>
    kind = name[4:].split("-")[0]
    if kind == "bip39" and name == "pat-bip39-mt32":
        kind = "bip39mt"
    return (kind, None)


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


def spawn(source: str, kind: str, wordlist):
    args = [sys.executable, "-u", "-m", "kpool.scanworker",
            "--pool", f"{SCAN_ADDR[0]}:{SCAN_ADDR[1]}",
            "--worker", WORKER,
            "--pattern", kind,
            "--source", source,
            "--watchlist", "watchlist.txt",
            "--workers", "1"]
    if wordlist:
        args += ["--wordlist", wordlist]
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
        spec = source_spec(cur)
        if spec:
            kind, wl = spec
            live = [p for p in kids.get(cur, []) if p.poll() is None]
            kids[cur] = live
            while len(live) < args.workers:
                live.append(spawn(cur, kind, wl))
                print(f"[fleet] spawned worker on {cur}", flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
