"""JLP wire protocol codec (server side).

Implements the byte layout documented in collider/docs/JLP-PROTOCOL.md and
src/pool/jlp_wire_generated.hpp. All multi-byte ints little-endian; EC
coordinates and range bounds are big-endian opaque bytes.
"""

import struct

MAGIC = b"KANG"
MAX_MESSAGE_SIZE = 1_048_576
MAX_BATCH_SIZE = 10_000
PROTOCOL_VERSION = 4
MIN_CLIENT_VERSION = 3  # compatibility floor
AUTH_TIMEOUT_SECS = 30
KEEPALIVE_SECS = 20

# Message types
AUTH = 0x01
AUTH_OK = 0x02
AUTH_FAIL = 0x03
WORK_REQ = 0x10
WORK_ASN = 0x11
DP_SUBMIT = 0x20          # deprecated v1
DP_ACK = 0x21
DP_BATCH = 0x22           # deprecated v1
DP_SUBMIT_V2 = 0x23
DP_BATCH_V2 = 0x24
DP_SUBMIT_V3 = 0x25
DP_BATCH_V3 = 0x26
STATS_REQ = 0x30
STATS_RSP = 0x31
CHALLENGE = 0x32
CHALLENGE_RSP = 0x33
SOLUTION = 0x40
PING = 0x50
PONG = 0x51
MAINTENANCE = 0x60
MSG_ERROR = 0xFF

# kangaroo_type values in WorkAssignment
KANG_TAME_ONLY = 1
KANG_WILD_ONLY = 2

# DP type byte values
DP_TAME = 0
DP_WILD = 1

HEADER = struct.Struct("<4sBBH")


def pack_header(mtype: int, payload: bytes, flags: int = PROTOCOL_VERSION) -> bytes:
    return HEADER.pack(MAGIC, mtype, flags, len(payload)) + payload


def unpack_header(data: bytes):
    magic, mtype, flags, size = HEADER.unpack(data[:8])
    if magic != MAGIC:
        raise ValueError("bad magic")
    return mtype, flags, size


# ---- payloads -------------------------------------------------------------

def pack_auth_ok(flags_advert: int = 0) -> bytes:
    """AuthOkPayload, 388 bytes (v1.5.5 layout incl. manifest_sig)."""
    latest = b"1.5.5".ljust(16, b"\x00")
    minimum = b"1.5.0".ljust(16, b"\x00")
    url = b"\x00" * 256
    sha = b"\x00" * 32
    sig = b"\x00" * 64  # unsigned -> client refuses auto-update (safe default)
    return struct.pack("<16s16sB3s256s32s64s", latest, minimum,
                       flags_advert, b"\x00" * 3, url, sha, sig)


def unpack_auth_v2(payload: bytes):
    """AuthPayloadV2 (120 B): worker_name[64], password[32], ts_ms u64, nonce[16]."""
    name_raw, pw, ts, nonce = struct.unpack("<64s32sQ16s", payload)
    name = name_raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
    password = pw.split(b"\x00", 1)[0].decode("utf-8", "replace")
    return {"worker_name": name, "password": password,
            "timestamp_ms": ts, "nonce": nonce}


def pack_work_assignment(pubkey33: bytes, range_start: int, range_end: int,
                         dp_bits: int, work_id: int, kangaroo_type: int,
                         offset_a: int, offset_b: int) -> bytes:
    """WorkAssignment, 126 B."""
    assert len(pubkey33) == 33
    return struct.pack(
        "<33s32s32sIQBQQ",
        pubkey33,
        range_start.to_bytes(32, "big"),
        range_end.to_bytes(32, "big"),
        dp_bits, work_id, kangaroo_type, offset_a, offset_b)


def unpack_dp_v2(payload: bytes, offset: int = 0):
    """One DistinguishedPointV2 (78 B) at payload offset."""
    (work_id, seq) = struct.unpack_from("<QI", payload, offset)
    x = payload[offset + 12: offset + 44]
    d = payload[offset + 44: offset + 76]
    dtype = payload[offset + 76]
    dp_bits = payload[offset + 77]
    return {"work_id": work_id, "sequence": seq, "x": x, "d": d,
            "type": dtype, "dp_bits": dp_bits}


def unpack_dp_v3(payload: bytes, offset: int = 0):
    """One DistinguishedPointV3 (114 B) at payload offset."""
    dp = unpack_dp_v2(payload, offset)
    dp["ckpt_root"] = payload[offset + 78: offset + 110]
    (dp["n_segments"],) = struct.unpack_from("<I", payload, offset + 110)
    return dp


def iter_dp_batch(payload: bytes, v3: bool):
    """Yield DP dicts from a DP_BATCH(_V2/_V3) payload."""
    (count,) = struct.unpack_from("<I", payload, 0)
    rec_size = 114 if v3 else 78
    out = []
    off = 4
    for _ in range(count):
        if off + rec_size > len(payload):
            raise ValueError("truncated DP batch")
        out.append(unpack_dp_v3(payload, off) if v3 else unpack_dp_v2(payload, off))
        off += rec_size
    return out


def pack_dp_ack(accepted: int) -> bytes:
    return struct.pack("<I", accepted)


def pack_pool_stats(total_dps: int, total_workers: int, active_workers: int,
                    dps_per_second: float, your_share: float,
                    your_dps: int, uptime_seconds: int) -> bytes:
    return struct.pack("<QIIffQI", total_dps, total_workers, active_workers,
                       dps_per_second, your_share, your_dps, uptime_seconds)


def pack_maintenance(active: int = 1, retry_after_secs: int = 60,
                     message: str = "") -> bytes:
    return struct.pack("<BBI256s", active, 0, retry_after_secs,
                       message.encode()[:256].ljust(256, b"\x00"))


def pack_solution(privkey_hex: str, work_id: int = 0) -> bytes:
    """SOLUTION payload. The exact reference layout is not published in the
    public docs; we use a self-describing JSON payload. Clients that only
    display/log it will show the JSON; conformant key recovery is unaffected
    because the key is computed server-side."""
    import json
    return json.dumps({"privkey_hex": privkey_hex, "work_id": work_id}).encode()
