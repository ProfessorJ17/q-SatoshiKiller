r"""Import an exposed/leaked/hardcoded private-key list as a scan source.

Normalizes and deduplicates candidate keys, writes a clean key file the
workers read via --pattern file --wordlist <file>, and registers a
pat-file-<name> source in sources.json so the server knows the space.

Accepted line formats (others are skipped):
  - 64 hex chars, optional 0x prefix, any case
  - decimal integer
  - blank lines and #-comments ignored

Usage (from C:\pzlab\kpool):
    python -m kpool.import_keys leaked.txt --name leaked
    # -> writes keys-leaked.txt + sources.json entry pat-file-leaked
    # then: python -m kpool.fleet  (it picks the source up via phase, or
    # enable it in the dashboard and set it as the scan phase)
"""

import argparse
import json
import os
import sys

from .patterns import N

HERE = os.path.dirname(os.path.abspath(__file__))
PKG_ROOT = os.path.dirname(HERE)


def parse_keys(path: str):
    keys = []
    seen = set()
    skipped = 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                if s.lower().startswith("0x"):
                    k = int(s, 16)
                elif len(s) == 64 and all(
                        c in "0123456789abcdefABCDEF" for c in s):
                    k = int(s, 16)
                else:
                    k = int(s, 10)
            except ValueError:
                skipped += 1
                continue
            if not (1 <= k < N):
                skipped += 1
                continue
            if k not in seen:
                seen.add(k)
                keys.append(k)
    return keys, skipped


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--name", required=True,
                    help="source suffix: pat-file-<name>")
    args = ap.parse_args()

    keys, skipped = parse_keys(args.file)
    if not keys:
        print("no valid keys found", file=sys.stderr)
        return 1

    out = os.path.join(PKG_ROOT, f"keys-{args.name}.txt")
    with open(out, "w") as f:
        f.write("# normalized deduped privkeys, one 64-hex per line\n")
        for k in keys:
            f.write(f"{k:064x}\n")

    sj = os.path.join(PKG_ROOT, "sources.json")
    data = {"sources": {}}
    if os.path.exists(sj):
        with open(sj) as f:
            data = json.load(f)
    src = f"pat-file-{args.name}"
    data.setdefault("sources", {})[src] = {
        "url": f"file:keys-{args.name}.txt",
        "ranges": [["0", str(len(keys))]],
    }
    with open(sj, "w") as f:
        json.dump(data, f, indent=2)

    print(f"{src}: {len(keys):,} keys "
          f"({skipped:,} lines skipped) -> {out}")
    print("restart the kpool server to pick up the new source")
    return 0


if __name__ == "__main__":
    sys.exit(main())
