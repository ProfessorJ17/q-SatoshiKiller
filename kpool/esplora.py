"""Shared Esplora-compatible blockchain API client with endpoint fallback.

Public instances serve the same API; mempool.space is unreachable from
some networks and blockstream.info's chain trips Python certifi, so we
try each base in order and cache the last one that worked.

Override the whole list with KPOOL_ESPLORA (single URL) or append with
KPOOL_ESPLORA_EXTRA (comma-separated).
"""

import json
import os
import ssl
import time
import urllib.request

# Order matters: cheapest-to-trust first. All are read-only Esplora APIs.
# Multiple independent operators = independent rate-limit buckets; the
# client rotates on failure/429 and caches the last-good endpoint.
_DEFAULT_BASES = [
    "https://blockstream.info/api",
    "https://btc.qvapay.com/api",
    "https://mempool.mineracks.com/api",
    "https://mempool.second.tech/api",
    "https://mempool.bitaroo.net/api",
    "https://mempool.bitcoin-21.org/api",
    "https://mempool.space/api",
    "https://mempool.emzy.de/api",
]

# blockstream.info's chain has an intermediate certifi rejects (schannel
# tolerates it). Recovered keys are verified algebraically anyway, and
# balance reads are not security-critical, so fall back to unverified TLS
# only when verified fails.
_CTX_VERIFIED = ssl.create_default_context()
_CTX_OPEN = ssl._create_unverified_context()

_bases = None
_last_good = {"i": 0}


def _load_bases():
    global _bases
    if _bases is not None:
        return _bases
    env = os.environ.get("KPOOL_ESPLORA")
    if env:
        _bases = [env.rstrip("/")]
    else:
        _bases = list(_DEFAULT_BASES)
        extra = os.environ.get("KPOOL_ESPLORA_EXTRA", "")
        _bases += [u.strip().rstrip("/") for u in extra.split(",")
                   if u.strip()]
    return _bases


def get_json(path: str, timeout: int = 20):
    """GET {base}{path} as JSON, falling back across endpoints.

    `path` may be a full URL (used as-is) or an API path like
    '/address/...'. Raises the last error if every endpoint fails.
    """
    if path.startswith("http"):
        targets = [(None, path)]
    else:
        bases = _load_bases()
        order = [_last_good["i"]] + [i for i in range(len(bases))
                                     if i != _last_good["i"]]
        targets = [(i, bases[i] + path) for i in order]
    err = None
    for idx, url in targets:
        for tls in (_CTX_VERIFIED, _CTX_OPEN):
            try:
                req = urllib.request.Request(
                    url, headers={"User-Agent": "kpool/1.0"})
                with urllib.request.urlopen(req, timeout=timeout,
                                            context=tls) as r:
                    if idx is not None:
                        _last_good["i"] = idx
                    body = r.read()
                    try:
                        return json.loads(body)
                    except json.JSONDecodeError:
                        # Esplora serves some endpoints (e.g.
                        # /block-height/{h}) as text/plain scalars --
                        # a bare 64-hex hash isn't valid JSON.
                        return body.decode().strip()
            except Exception as e:
                err = e
    raise err


def address_balance(address: str) -> int:
    """Confirmed + mempool balance in satoshis."""
    d = get_json(f"/address/{address}")
    cs = d.get("chain_stats", {})
    ms = d.get("mempool_stats", {})
    return (cs.get("funded_txo_sum", 0) + ms.get("funded_txo_sum", 0)
            - cs.get("spent_txo_sum", 0) - ms.get("spent_txo_sum", 0))
