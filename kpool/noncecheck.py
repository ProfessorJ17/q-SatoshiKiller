#!/usr/bin/env python3
"""noncecheck — ECDSA nonce-reuse (k-reuse) scanner.

Not a key pool: this is a signature analyzer. It pulls the tx history of
target addresses (mempool.space / Esplora API), extracts every
(pubkey, r, s, sighash) signature, groups them by pubkey, and whenever the
same r appears twice under one pubkey it recovers the private key:

    k = (z1 - z2) / (s1 - s2)   (mod n)
    d = (s1*k - z1) / r         (mod n)

Every spend also REVEALS the pubkey, so address-only targets (e.g. the
puzzle sweep) gain known pubkeys for free as their coins move.

Supported input types: P2PKH, P2PK (legacy sighash), P2WPKH and
P2SH-P2WPKH (BIP143), and P2TR key-path spends (BIP340 Schnorr --
duplicate R_x under one x-only pubkey recovers the key the same way).
P2WSH multisig / taproot script-path are detected but skipped.

Usage:
    python -m kpool.noncecheck                      # all puzzle addrs
    python -m kpool.noncecheck --addr-file addrs.txt
    python -m kpool.noncecheck --max-pages 5 --delay 0.2
"""

import argparse
import hashlib
import json
import os
import sqlite3
import time

from coincurve import PrivateKey

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


# ------------------------------------------------------------ http/json ---

def _get(path: str, tries: int = 3):
    """GET via the shared Esplora client (endpoint fallback built in)."""
    from .esplora import get_json
    err = None
    for i in range(tries):
        try:
            return get_json(path)
        except Exception as e:
            err = e
            time.sleep(1.5 * (i + 1))
    raise err


# ------------------------------------------------------- serialization ----

def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def vi(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def ser_outpoint(txid: str, vout: int) -> bytes:
    return bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little")


def ser_txout(value_sat: int, script_hex: str) -> bytes:
    spk = bytes.fromhex(script_hex)
    return value_sat.to_bytes(8, "little") + vi(len(spk)) + spk


def ser_sequence(seq: int) -> bytes:
    return (seq & 0xFFFFFFFF).to_bytes(4, "little")


# ------------------------------------------------------------- script -----

def pushdata(script: bytes):
    """-> list of pushed items (bytes). Non-push opcodes end parsing."""
    out, i = [], 0
    while i < len(script):
        op = script[i]
        i += 1
        if op == 0x00:
            out.append(b"")
            continue
        if 1 <= op <= 75:
            out.append(script[i:i + op])
            i += op
            continue
        if op == 0x4c:                       # PUSHDATA1
            n = script[i]
            i += 1
            out.append(script[i:i + n])
            i += n
            continue
        if op == 0x4d:                       # PUSHDATA2
            n = int.from_bytes(script[i:i + 2], "little")
            i += 2
            out.append(script[i:i + n])
            i += n
            continue
        if op == 0x4e:                       # PUSHDATA4
            n = int.from_bytes(script[i:i + 4], "little")
            i += 4
            out.append(script[i:i + n])
            i += n
            continue
        return out, False                  # opcode hit -> not push-only
    return out, True


def parse_der_sig(b: bytes):
    """DER sig + sighash byte -> (r, s, hashtype) or None."""
    if len(b) < 9 or b[0] != 0x30:
        return None
    try:
        pos = 2
        if b[1] & 0x80:                     # long-form seq length
            nlen = b[1] & 0x7F
            if nlen > 2:
                return None
            pos = 2 + nlen
        if b[pos] != 0x02:
            return None
        rlen = b[pos + 1]
        r = int.from_bytes(b[pos + 2:pos + 2 + rlen], "big")
        pos += 2 + rlen
        if pos >= len(b) or b[pos] != 0x02:
            return None
        slen = b[pos + 1]
        s = int.from_bytes(b[pos + 2:pos + 2 + slen], "big")
        pos += 2 + slen
        if pos >= len(b):
            return None
        return r, s, b[pos]
    except (IndexError, ValueError):
        return None


def is_pubkey(b: bytes) -> bool:
    return len(b) in (33, 65) and b[0] in (0x02, 0x03, 0x04)


def script_type(spk: bytes):
    """-> 'p2pkh'|'p2pk'|'p2wpkh'|'p2sh'|'p2tr'|'other'"""
    if len(spk) == 25 and spk[:3] == b"\x76\xa9\x14" and spk[-2:] == b"\x88\xac":
        return "p2pkh"
    if len(spk) in (35, 67) and spk[-1] == 0xAC and is_pubkey(spk[1:-1]):
        return "p2pk"
    if len(spk) == 22 and spk[:2] == b"\x00\x14":
        return "p2wpkh"
    if len(spk) == 23 and spk[:2] == b"\xa9\x14":
        return "p2sh"
    if len(spk) == 34 and spk[:2] == b"\x51\x20":
        return "p2tr"
    return "other"


# ------------------------------------------------------------ sighash -----

def legacy_sighash(tx: dict, idx: int, scriptcode_hex: str,
                   hashtype: int = 1) -> int:
    """Pre-segwit sighash, SIGHASH_ALL only."""
    sc = bytes.fromhex(scriptcode_hex)
    b = tx["version"].to_bytes(4, "little", signed=True)
    b += vi(len(tx["vin"]))
    for j, vin in enumerate(tx["vin"]):
        b += ser_outpoint(vin["txid"], vin["vout"])
        if j == idx:
            b += vi(len(sc)) + sc
        else:
            b += b"\x00"
        b += ser_sequence(vin.get("sequence", 0xFFFFFFFF))
    b += vi(len(tx["vout"]))
    for v in tx["vout"]:
        b += ser_txout(v["value"], v["scriptpubkey"])
    b += tx["locktime"].to_bytes(4, "little")
    b += hashtype.to_bytes(4, "little")
    return int.from_bytes(dsha(b), "big")


def bip143_sighash(tx: dict, idx: int, scriptcode_hex: str,
                   amount_sat: int, hashtype: int = 1) -> int:
    """BIP143 (segwit v0) sighash, SIGHASH_ALL only."""
    sc = bytes.fromhex(scriptcode_hex)
    hp = dsha(b"".join(ser_outpoint(v["txid"], v["vout"]) for v in tx["vin"]))
    hs = dsha(b"".join(ser_sequence(v.get("sequence", 0xFFFFFFFF))
                       for v in tx["vin"]))
    ho = dsha(b"".join(ser_txout(v["value"], v["scriptpubkey"])
                       for v in tx["vout"]))
    vin = tx["vin"][idx]
    b = tx["version"].to_bytes(4, "little", signed=True)
    b += hp + hs
    b += ser_outpoint(vin["txid"], vin["vout"])
    b += vi(len(sc)) + sc
    b += amount_sat.to_bytes(8, "little")
    b += ser_sequence(vin.get("sequence", 0xFFFFFFFF))
    b += ho
    b += tx["locktime"].to_bytes(4, "little")
    b += hashtype.to_bytes(4, "little")
    return int.from_bytes(dsha(b), "big")


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    th = _sha256(tag.encode())
    return _sha256(th + th + msg)


def bip341_sighash(tx: dict, idx: int, get_prev) -> int | None:
    """BIP341 (Taproot) key-path sighash, SIGHASH_DEFAULT only.

    Needs prevouts (scriptPubKey + amount) for EVERY input -- get_prev
    is the same fetcher extract_sigs uses (cached by callers)."""
    prevs = [get_prev(v["txid"], v["vout"]) for v in tx["vin"]]
    if any(p is None for p in prevs):
        return None
    spks = [bytes.fromhex(p["scriptpubkey"]) for p in prevs]
    sha_prevouts = _sha256(b"".join(
        ser_outpoint(v["txid"], v["vout"]) for v in tx["vin"]))
    sha_amounts = _sha256(b"".join(
        p["value"].to_bytes(8, "little") for p in prevs))
    sha_scriptpubkeys = _sha256(b"".join(
        vi(len(s)) + s for s in spks))
    sha_sequences = _sha256(b"".join(
        ser_sequence(v.get("sequence", 0xFFFFFFFF)) for v in tx["vin"]))
    sha_outputs = _sha256(b"".join(
        ser_txout(v["value"], v["scriptpubkey"]) for v in tx["vout"]))
    vin = tx["vin"][idx]
    prev = prevs[idx]
    spk = spks[idx]
    # input info for ext_flag=0, no annex:
    # outpoint || amount || scriptPubKey || nSequence
    inp = (ser_outpoint(vin["txid"], vin["vout"])
           + prev["value"].to_bytes(8, "little")
           + vi(len(spk)) + spk
           + ser_sequence(vin.get("sequence", 0xFFFFFFFF)))
    sigmsg = (bytes([0])                       # hash_type = SIGHASH_DEFAULT
              + tx["version"].to_bytes(4, "little", signed=True)
              + tx["locktime"].to_bytes(4, "little")
              + sha_prevouts + sha_amounts + sha_scriptpubkeys
              + sha_sequences + sha_outputs
              + bytes([0])                     # spend_type: ext=0, annex=0
              + inp)
    # epoch 0 prefix, then the tagged hash
    return int.from_bytes(_tagged_hash("TapSighash", b"\x00" + sigmsg),
                          "big")


def bip340_challenge(rx: bytes, px: bytes, msg32: bytes) -> int:
    """BIP340 challenge e = int(tagged_hash(tag, Rx||Px||m))."""
    return int.from_bytes(
        _tagged_hash("BIP0340/challenge", rx + px + msg32), "big")


# -------------------------------------------------- signature extraction --

def _p2pkh_scriptcode(pubkey_hex: str) -> str:
    h160 = hashlib.new("ripemd160",
                       hashlib.sha256(bytes.fromhex(pubkey_hex))
                       .digest()).digest()
    return "76a914" + h160.hex() + "88ac"


def extract_sigs(tx: dict, get_prev):
    """-> list of dicts {pubkey, r, s, hashtype, txid, vin_idx, kind,
    z (sighash int or None), prev_spk, amount}.

    get_prev(txid, vout) -> {scriptpubkey, value} | None.
    """
    out = []
    for idx, vin in enumerate(tx["vin"]):
        wit = vin.get("witness") or []
        scriptsig = bytes.fromhex(vin.get("scriptsig", ""))
        prev = get_prev(vin["txid"], vin["vout"])
        if prev is None:
            continue
        spk = bytes.fromhex(prev["scriptpubkey"])
        st = script_type(spk)
        rec = {"txid": tx["txid"], "vin_idx": idx, "prev_spk": prev,
               "z": None, "scriptcode": None, "amount": prev["value"],
               "kind": st}

        # ---- segwit paths -------------------------------------------------
        if wit:
            # P2WPKH native: witness = [sig, pubkey]
            if st == "p2wpkh" and len(wit) == 2 and is_pubkey(
                    bytes.fromhex(wit[1])):
                sig = parse_der_sig(bytes.fromhex(wit[0]))
                if sig:
                    r, s, ht = sig
                    pub = wit[1]
                    rec.update(pubkey=pub, r=r, s=s, hashtype=ht,
                               scriptcode=_p2pkh_scriptcode(pub),
                               segwit=True)
                    out.append(rec)
                    continue
            # P2SH-P2WPKH: scriptsig pushes redeemscript 0014{h160}
            if st == "p2sh":
                items, ok = pushdata(scriptsig)
                if ok and items and items[-1][:2] == b"\x00\x14" \
                        and len(items[-1]) == 22 and len(wit) == 2 \
                        and is_pubkey(bytes.fromhex(wit[1])):
                    sig = parse_der_sig(bytes.fromhex(wit[0]))
                    if sig:
                        r, s, ht = sig
                        pub = wit[1]
                        rec.update(pubkey=pub, r=r, s=s, hashtype=ht,
                                   scriptcode=_p2pkh_scriptcode(pub),
                                   segwit=True, kind="p2sh-p2wpkh")
                        out.append(rec)
                        continue
            # P2TR key-path: witness = [64-byte schnorr sig], x-only
            # pubkey lives in the prevout scriptPubKey (no parsing of
            # the witness pubkey needed). Script-path spends have
            # >=2 witness items and are skipped.
            if st == "p2tr" and len(wit) == 1 and len(wit[0]) == 64:
                sig64 = bytes.fromhex(wit[0])
                rec.update(
                    pubkey=spk[2:34].hex(),          # x-only, 64 hex
                    r=int.from_bytes(sig64[:32], "big"),
                    s=int.from_bytes(sig64[32:], "big"),
                    hashtype=1, schnorr=True,
                    z=bip341_sighash(tx, idx, get_prev))
                out.append(rec)
                continue
            # P2WSH / other witness programs: detected, unsupported
            rec["kind"] = "p2wsh-or-other"
            out.append(rec)
            continue

        # ---- legacy paths -------------------------------------------------
        items, ok = pushdata(scriptsig)
        if not ok or not items:
            continue
        sig_item = next((p for p in items if parse_der_sig(p)), None)
        if sig_item is None:
            continue
        r, s, ht = parse_der_sig(sig_item)
        # P2PKH: last push is the pubkey
        if st == "p2pkh" and len(items) >= 2 and is_pubkey(items[-1]):
            pub = items[-1].hex()
            rec.update(pubkey=pub, r=r, s=s, hashtype=ht,
                       scriptcode=prev["scriptpubkey"], segwit=False)
            out.append(rec)
        elif st == "p2pk":
            # pubkey lives in the prevout scriptPubKey
            spk_items, _ = pushdata(spk)
            pubs = [p for p in spk_items if is_pubkey(p)]
            if pubs:
                rec.update(pubkey=pubs[0].hex(), r=r, s=s, hashtype=ht,
                           scriptcode=prev["scriptpubkey"], segwit=False)
                out.append(rec)
        else:
            rec["kind"] = f"legacy-{st}"
            out.append(rec)
    return out


def tx_sig_records(tx: dict, get_prev, addr: str = ""):
    """extract_sigs + sighash -> wire-ready records (hex fields).

    Shared by the standalone analyzer and noncepool workers. Each record:
    {pubkey, r, s, z, txid, vin, addr} -- r/s/z hex, z '' when the
    sighash type isn't SIGHASH_ALL."""
    out = []
    for r in extract_sigs(tx, get_prev):
        if "pubkey" not in r:
            continue
        if r.get("schnorr"):
            z = r.get("z")          # BIP341 sighash precomputed
        elif r["hashtype"] != 1:
            z = None
        elif r.get("segwit"):
            z = bip143_sighash(tx, r["vin_idx"], r["scriptcode"],
                               r["amount"])
        else:
            z = legacy_sighash(tx, r["vin_idx"], r["scriptcode"])
        out.append({
            "pubkey": r["pubkey"],
            "r": f"{r['r']:064x}", "s": f"{r['s']:064x}",
            "z": f"{z:064x}" if z is not None else "",
            "txid": r["txid"], "vin": r["vin_idx"], "addr": addr})
    return out


# ------------------------------------------------------------- recovery ---

def recover_privkey(sigs):
    """sigs: list of records sharing pubkey+r. -> int privkey or None."""
    # pairwise: any two with different s give a shot
    for i in range(len(sigs)):
        for j in range(i + 1, len(sigs)):
            a, b = sigs[i], sigs[j]
            if a["s"] == b["s"] or a["z"] is None or b["z"] is None:
                continue
            try:
                k = ((a["z"] - b["z"]) * pow(a["s"] - b["s"], -1, N)) % N
                d = ((a["s"] * k - a["z"]) * pow(a["r"], -1, N)) % N
            except ValueError:
                continue
            if not (1 <= d < N):
                continue
            # verify against the pubkey
            try:
                pk = PrivateKey(d.to_bytes(32, "big"))
                comp = pk.public_key.format(compressed=True).hex()
                if comp == a["pubkey"] or \
                        pk.public_key.format(compressed=False).hex() \
                        == a["pubkey"]:
                    return d
            except Exception:
                continue
    return None


def _xonly_pubkey(priv_int: int) -> bytes:
    """x-coordinate (32B) of the pubkey for priv_int."""
    pk = PrivateKey((priv_int % N).to_bytes(32, "big")).public_key
    return pk.format(compressed=False)[1:33]


def recover_schnorr(sigs):
    """BIP340 nonce-reuse recovery. sigs share pubkey (x-only hex) +
    r (R_x int); each has s (int) and z (BIP341 sighash int).

    s_i = k + e_i*d  =>  d = (s1 - s2) / (e1 - e2)  (mod n)
    """
    px = bytes.fromhex(sigs[0]["pubkey"])
    rx = sigs[0]["r"].to_bytes(32, "big")
    for i in range(len(sigs)):
        for j in range(i + 1, len(sigs)):
            a, b = sigs[i], sigs[j]
            if a["s"] == b["s"] or not a.get("z") or not b.get("z"):
                continue
            try:
                e1 = bip340_challenge(rx, px, a["z"].to_bytes(32, "big"))
                e2 = bip340_challenge(rx, px, b["z"].to_bytes(32, "big"))
                d = ((a["s"] - b["s"]) * pow((e1 - e2) % N, -1, N)) % N
            except (ValueError, OverflowError):
                continue
            if not (1 <= d < N):
                continue
            try:
                if _xonly_pubkey(d) == px:
                    return d
            except Exception:
                continue
    return None


def recover_related(sigs, max_c: int = 256, anchor_first: bool = False):
    """Related-nonce recovery: k_b = k_a + c for small |c|.

    Some faulty signers increment nonces by tiny constants instead of
    reusing them exactly. For each pair we solve for d as a function of
    c and test c in [-max_c, max_c].

    ECDSA:  s*k = z + r*d  =>  k = (z + r*d)/s
      d(c) = (c + z_a/s_a - z_b/s_b) / (r_b/s_b - r_a/s_a)
    Schnorr: s = k + e*d  =>  k = s - e*d
      d(c) = (s_a - s_b + c) / (e_a - e_b)

    sigs: dicts {pubkey, r, s, z} -- z is the sighash int (ECDSA) or
    BIP341 sighash int (schnorr). Schnorr sigs have len(pubkey)==64.
    anchor_first=True tests only sigs[0] vs the rest (incremental pool
    use); False tests all pairs (standalone analysis).
    Returns (privkey int, offset c) or None.
    """
    schnorr = len(sigs[0]["pubkey"]) == 64
    px = bytes.fromhex(sigs[0]["pubkey"]) if schnorr else None
    if anchor_first:
        # sigs[0] is the NEW record; only test it against the rest --
        # stored-vs-stored pairs were already checked on arrival.
        pairs = [(0, j) for j in range(1, len(sigs))]
    else:
        pairs = [(i, j) for i in range(len(sigs))
                 for j in range(i + 1, len(sigs))]
    for i, j in pairs:
        a, b = sigs[i], sigs[j]
        if a["r"] == b["r"] or a["s"] == b["s"]:
            continue
        if not a.get("z") or not b.get("z"):
            continue
        try:
            if schnorr:
                # related nonce => DIFFERENT r (different R points);
                # e_i uses each sig's own R_x.
                e_a = bip340_challenge(
                    a["r"].to_bytes(32, "big"), px,
                    a["z"].to_bytes(32, "big"))
                e_b = bip340_challenge(
                    b["r"].to_bytes(32, "big"), px,
                    b["z"].to_bytes(32, "big"))
                den = pow((e_a - e_b) % N, -1, N)
                # d = (s_a - s_b + c) * den  -- linear in c
                base = ((a["s"] - b["s"]) * den) % N
                step = den
            else:
                ia = pow(a["s"], -1, N)
                ib = pow(b["s"], -1, N)
                num = (a["z"] * ia - b["z"] * ib) % N
                den = pow((b["r"] * ib - a["r"] * ia) % N, -1, N)
                # d = (c + num) * den
                base = (num * den) % N
                step = den
        except (ValueError, OverflowError):
            continue
        for c in range(-max_c, max_c + 1):
            d = (base + c * step) % N
            if not (1 <= d < N):
                continue
            try:
                if schnorr:
                    if _xonly_pubkey(d) == px:
                        return d, c
                else:
                    pk = PrivateKey(d.to_bytes(32, "big")).public_key
                    comp = pk.format(compressed=True).hex()
                    if comp == a["pubkey"] or \
                            pk.format(compressed=False).hex() \
                            == a["pubkey"]:
                        return d, c
            except Exception:
                continue
    return None


# ---------------------------------------------------------------- main ----

def _prev_fetcher(cache):
    def get_prev(txid, vout):
        key = (txid, vout)
        if key in cache:
            return cache[key]
        try:
            tx = _get(f"/tx/{txid}")
            if 0 <= vout < len(tx["vout"]):
                v = tx["vout"][vout]
                cache[key] = {"scriptpubkey": v["scriptpubkey"],
                              "value": v["value"]}
                return cache[key]
        except Exception:
            pass
        cache[key] = None
        return None
    return get_prev


def _address_txs(addr: str, max_pages: int):
    """-> list of tx dicts (newest first), paginating the confirmed chain."""
    txs = _get(f"/address/{addr}/txs")
    seen = {t["txid"] for t in txs}
    out = list(txs)
    last = txs[-1]["txid"] if txs else None
    for _ in range(max_pages - 1):
        if not last:
            break
        page = _get(f"/address/{addr}/txs/chain?after_txid={last}")
        new = [t for t in page if t["txid"] not in seen]
        if not new:
            break
        for t in new:
            seen.add(t["txid"])
        out.extend(new)
        last = new[-1]["txid"]
    return out


def default_addresses():
    addrs = []
    pj = os.path.join(os.path.dirname(__file__), "puzzle_addresses.json")
    if os.path.exists(pj):
        addrs += list(json.load(open(pj)).values())
    # found keys from ledger.db if present
    led = os.environ.get("KPOOL_LEDGER", "ledger.db")
    for cand in (led, os.path.join(os.path.dirname(__file__), "..",
                                   "ledger.db")):
        if os.path.exists(cand):
            try:
                con = sqlite3.connect(cand)
                for (a,) in con.execute(
                        "SELECT address FROM found_keys"):
                    if a and a not in addrs:
                        addrs.append(a)
                con.close()
            except Exception:
                pass
            break
    return addrs


def main():
    ap = argparse.ArgumentParser(prog="kpool-noncecheck")
    ap.add_argument("--addr-file", default=None,
                    help="file with one address per line (default: all "
                         "puzzle addresses + found_keys)")
    ap.add_argument("--max-pages", type=int, default=4,
                    help="tx-history pages per address (25 txs/page)")
    ap.add_argument("--max-txs", type=int, default=0,
                    help="cap total txs fetched (0 = no cap)")
    ap.add_argument("--delay", type=float, default=0.12,
                    help="seconds between API calls")
    ap.add_argument("--json", default=None, help="write report JSON here")
    args = ap.parse_args()

    if args.addr_file:
        addrs = [l.strip() for l in open(args.addr_file)
                 if l.strip() and not l.startswith("#")]
    else:
        addrs = default_addresses()
    print(f"[noncecheck] {len(addrs)} target addresses")

    get_prev = _prev_fetcher({})
    # pubkey -> list of sig records
    by_pub = {}
    n_tx = n_sig = n_unsup = 0
    t0 = time.time()

    for ai, addr in enumerate(addrs):
        try:
            txs = _address_txs(addr, args.max_pages)
        except Exception as e:
            print(f"[{ai+1}/{len(addrs)}] {addr}: fetch failed {e}")
            continue
        for tx in txs:
            if args.max_txs and n_tx >= args.max_txs:
                break
            n_tx += 1
            time.sleep(args.delay)
            full = tx if "vin" in tx else _get(f"/tx/{tx['txid']}")
            recs = extract_sigs(full, get_prev)
            for r in recs:
                if "pubkey" not in r:
                    n_unsup += 1
                    continue
                if r.get("schnorr"):
                    pass                     # z precomputed in extract
                elif r["hashtype"] != 1:
                    r["z"] = None           # only SIGHASH_ALL for now
                    n_unsup += 1
                elif r.get("segwit"):
                    r["z"] = bip143_sighash(
                        full, r["vin_idx"], r["scriptcode"], r["amount"])
                else:
                    r["z"] = legacy_sighash(
                        full, r["vin_idx"], r["scriptcode"])
                n_sig += 1
                by_pub.setdefault(r["pubkey"], []).append(r)
        if (ai + 1) % 10 == 0 or ai == len(addrs) - 1:
            print(f"[{ai+1}/{len(addrs)}] {addr}: txs={n_tx} sigs={n_sig} "
                  f"pubkeys={len(by_pub)} unsup={n_unsup} "
                  f"({time.time()-t0:.0f}s)")

    # ---- find duplicate r per pubkey ------------------------------------
    print("\n=== duplicate-r groups ===")
    found = []
    report = {"addresses": len(addrs), "txs": n_tx, "signatures": n_sig,
              "pubkeys": len(by_pub), "unsupported": n_unsup,
              "dup_r_groups": [], "recovered": []}
    for pub, sigs in sorted(by_pub.items()):
        by_r = {}
        for s in sigs:
            if s["z"] is not None:
                by_r.setdefault(s["r"], []).append(s)
        for r, group in by_r.items():
            if len(group) < 2:
                continue
            entry = {"pubkey": pub, "r": hex(r), "sigs": len(group),
                     "txids": sorted({g["txid"] for g in group})}
            report["dup_r_groups"].append(entry)
            print(f"  pubkey {pub[:20]}... r={hex(r)[:18]}... "
                  f"x{len(group)} txs={entry['txids'][:3]}")
            d = (recover_schnorr(group) if len(pub) == 64
                 else recover_privkey(group))
            if d is not None:
                hx = f"{d:064x}"
                entry["privkey_hex"] = hx
                report["recovered"].append(entry)
                print(f"    !!! PRIVATE KEY RECOVERED: {hx}")

    if args.json:
        with open(args.json, "w") as f:
            json.dump(report, f, indent=1)
        print(f"\nreport -> {args.json}")
    print(f"\ndone: {n_tx} txs, {n_sig} sigs, {len(by_pub)} pubkeys, "
          f"{len(report['dup_r_groups'])} dup-r groups, "
          f"{len(report['recovered'])} keys recovered")


if __name__ == "__main__":
    main()
