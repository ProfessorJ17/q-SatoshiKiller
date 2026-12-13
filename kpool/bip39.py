"""Minimal BIP39 (mnemonic) + BIP32 primitives -- stdlib + coincurve only.

Used by the pat-bip39-mt32 pattern source (Trust Wallet / Milk Sad
class: MT19937 seeded with 32 bits -> 128-bit entropy -> 12-word
mnemonic -> BIP32 derivation).
"""

import hashlib
import hmac
import os

from . import crypto
from coincurve import PrivateKey

N = crypto.N
_HARD = 0x80000000

_WORDS = None


def _words():
    global _WORDS
    if _WORDS is None:
        path = os.path.join(os.path.dirname(__file__), "bip39_words.txt")
        with open(path, encoding="utf-8") as f:
            _WORDS = [w.strip() for w in f if w.strip()]
        assert len(_WORDS) == 2048
    return _WORDS


def mnemonic_from_entropy(ent: bytes) -> str:
    """BIP39 entropy bytes -> mnemonic sentence.

    ent must be 16/20/24/28/32 bytes (128-256 bits). Checksum = first
    ent_len*8/32 bits of SHA256(ent), appended MSB-first."""
    nbits = len(ent) * 8
    bits = format(int.from_bytes(ent, "big"), f"0{nbits}b")
    cs_bits = nbits // 32
    cs = int.from_bytes(hashlib.sha256(ent).digest(), "big") >> (256 - cs_bits)
    bits += format(cs, f"0{cs_bits}b")
    words = _words()
    return " ".join(words[int(bits[i:i + 11], 2)]
                    for i in range(0, len(bits), 11))


def seed_from_mnemonic(mnemonic: str, passphrase: str = "") -> bytes:
    """BIP39 seed: PBKDF2-HMAC-SHA512(mnemonic, 'mnemonic'+passphrase)."""
    return hashlib.pbkdf2_hmac(
        "sha512", mnemonic.encode("utf-8"),
        ("mnemonic" + passphrase).encode("utf-8"), 2048, 64)


def master_from_seed(seed: bytes):
    """BIP32 master: I = HMAC-SHA512(key='Bitcoin seed', data=seed)."""
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k = int.from_bytes(I[:32], "big") % N
    return (k or None), I[32:]


def _serP(k: int) -> bytes:
    return PrivateKey(k.to_bytes(32, "big")).public_key.format(
        compressed=True)


def ckd_priv(k: int, c: bytes, index: int):
    """BIP32 private child derivation. index already includes hardened bit.
    data = serP(Kpar) || ser32(i)  (hardened: 0x00 || k256 || ser32(i)).
    Returns (child_k, child_c) or (None, None) on invalid child."""
    idx = index.to_bytes(4, "big")
    if index >= _HARD:
        data = b"\x00" + k.to_bytes(32, "big") + idx
    else:
        data = _serP(k) + idx
    I = hmac.new(c, data, hashlib.sha512).digest()
    IL = int.from_bytes(I[:32], "big")
    IR = I[32:]
    child = (IL + k) % N
    if IL >= N or child == 0:
        return None, None
    return child, IR


def parse_path(path: str):
    """'m/44'/0'/0'/0/0' -> [44+H, 0+H, 0+H, 0, 0]"""
    out = []
    for part in path.split("/")[1:]:
        if part.endswith("'"):
            out.append(int(part[:-1]) + _HARD)
        else:
            out.append(int(part))
    return out


def derive_path(seed64: bytes, path: str):
    """Full BIP39 seed -> BIP32 path -> privkey int (or None)."""
    k, c = master_from_seed(seed64)
    if k is None:
        return None
    for idx in parse_path(path):
        k, c = ckd_priv(k, c, idx)
        if k is None:
            return None
    return k
