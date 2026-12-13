"""secp256k1 helpers and kangaroo key recovery.

Key-recovery algebra follows the walk conventions documented in
collider/src/gpu/kangaroo_kernel.cu:

  * tame kangaroo:  point = (t0 + d_t) * G          (t0 known to server)
  * wild kangaroo:  point = (k + w0 + d_w) * G      (k = target privkey,
                                                    w0 known to server)

Collision (same x, possibly opposite y):
  t0 + d_t  ==  k + w0 + d_w   (mod n)   ->  k = t0 + d_t - w0 - d_w
  or with the negated point:
  t0 + d_t  == -(k + w0 + d_w) (mod n)   ->  k = -t0 - d_t - w0 - d_w

Because DPs carry only the X coordinate, each candidate is verified by
scalar-multiplying G and comparing to the target public key. The exact
convention used by a given client build is selected by `WalkConvention`
(see docs/PROTOCOL-NOTES.md); the default follows the collider kernel
comments. Synthetic self-tests exercise every convention.
"""

import coincurve
from coincurve import PrivateKey, PublicKey

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G_COMPRESSED = bytes.fromhex(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")


def is_valid_pubkey33(b: bytes) -> bool:
    try:
        PublicKey(b)
        return True
    except Exception:
        return False


def pubkey_from_priv(priv_int: int) -> bytes:
    return PrivateKey(priv_int.to_bytes(32, "big")).public_key.format(compressed=True)


def priv_from_pubkey_x(x32: bytes, target_pubkey33: bytes):
    """Not used for recovery; helper kept for completeness."""
    raise NotImplementedError


def point_add_scalars(*terms):
    """Sum of (scalar_int, sign) pairs -> point bytes (compressed) or None."""
    # We only need scalar math on exponents, not EC adds: walks are linear
    # in the exponent, so recovery is pure modular arithmetic + one verify.
    raise NotImplementedError


def scalar_mul_g(k_int: int) -> bytes:
    """k*G as compressed SEC bytes."""
    return PrivateKey((k_int % N).to_bytes(32, "big")).public_key.format(compressed=True)


def verify_privkey(k_int: int, target_pubkey33: bytes) -> bool:
    try:
        return scalar_mul_g(k_int) == target_pubkey33
    except Exception:
        return False


def x_only_to_candidates(x32: bytes):
    """Return the two possible compressed pubkeys for an X coordinate.

    Y-parity is unknown from a DP, so both 0x02 and 0x03 forms are tried.
    """
    out = []
    for prefix in (b"\x02", b"\x03"):
        cand = prefix + x32
        try:
            PublicKey(cand)  # validates the point is on the curve
            out.append(cand)
        except Exception:
            pass
    return out


def _be_signed_int(b32: bytes) -> int:
    """Interpret a 32-byte big-endian *signed* distance."""
    v = int.from_bytes(b32, "big", signed=False)
    # The wire format sign-extends a shorter signed integer into 32 bytes:
    # if the top bit of the *original* width was set it appears as 0xFF..FF
    # padding. Treat values with the high bit set as negative two's-complement.
    if v >= 1 << 255:
        return v - (1 << 256)
    return v


def recover_key(dp_tame: dict, dp_wild: dict, walk: "WalkConvention",
                target_pubkey33: bytes):
    """Try to recover the private key from a tame/wild DP collision.

    dp_*: dicts with keys x (32B), d (32B signed BE distance), type.
    walk: WalkConvention describing scalar offsets for each side.
    Returns int privkey or None.
    """
    d_t = _be_signed_int(dp_tame["d"])
    d_w = _be_signed_int(dp_wild["d"])

    t0 = walk.tame_start_scalar(dp_tame)
    w0 = walk.wild_start_scalar(dp_wild)

    # Candidate exponent equations. Each yields k mod n; we try the
    # point-equality and its negation because the DP stores X only.
    candidates = []
    # k + w0 + d_w  ==  t0 + d_t          -> k = t0 + d_t - w0 - d_w
    candidates.append((t0 + d_t - w0 - d_w) % N)
    # -(k + w0 + d_w) == t0 + d_t         -> k = -t0 - d_t - w0 - d_w
    candidates.append((-t0 - d_t - w0 - d_w) % N)
    # Mirror convention (wild2 tracks from -Q):
    # -(t0 + d_t) == k + w0 + d_w  handled by the second candidate above;
    # the third family covers wild starts measured from -Q directly:
    # k = w0 + d_w - t0 - d_t  (sign-flipped wild distance convention)
    candidates.append((w0 + d_w - t0 - d_t) % N)
    candidates.append((-w0 - d_w + t0 + d_t) % N)

    for k in candidates:
        if verify_privkey(k, target_pubkey33):
            return k
    return None


class WalkConvention:
    """Describes how DP distances map to curve scalars for one pool.

    Subclasses override the start-scalar hooks. The default assumes the
    server assigned each worker a known scalar window and the client
    started its kangaroo at offset_a (or a deterministic function of
    work_id) -- see assigner.py for what we actually put on the wire.
    """

    def tame_start_scalar(self, dp: dict) -> int:
        return int.from_bytes(dp.get("start_scalar", b"\x00" * 32), "big") % N

    def wild_start_scalar(self, dp: dict) -> int:
        return int.from_bytes(dp.get("start_scalar", b"\x00" * 32), "big") % N


class OffsetWindowConvention(WalkConvention):
    """Convention used by this server: the worker's kangaroo starts at
    scalar = chunk_base + start_offset_a (tame) or
    scalar = k + chunk_base + start_offset_a is *unknown* to the worker --
    for wild walks the offset is relative to the target point Q, i.e. the
    walked scalar is (k + base + off + d_w). We therefore store, per DP,
    the assigned `start_scalar` = base + offset_a for tame and
    `wild_extra` = base + offset_a for wild (the k part stays symbolic).
    """

    def tame_start_scalar(self, dp: dict) -> int:
        return dp["tame_base"] % N

    def wild_start_scalar(self, dp: dict) -> int:
        # returns the *known additive* part w0 (excludes k)
        return dp["wild_base"] % N
