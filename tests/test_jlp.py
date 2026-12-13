"""Wire codec tests: round-trips and spec-example encodings."""

import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kpool import jlp


def test_header_roundtrip():
    payload = b"\x01\x02\x03"
    frame = jlp.pack_header(jlp.AUTH, payload, flags=4)
    mtype, flags, size = jlp.unpack_header(frame[:8])
    assert mtype == jlp.AUTH and flags == 4 and size == 3
    assert frame[8:] == payload


def test_auth_v2_layout():
    # spec example: worker name 64B, password 32B, ts u64 LE, nonce 16B
    payload = (b"1Worker".ljust(64, b"\x00") + b"\x00" * 32 +
               (123456789).to_bytes(8, "little") + b"\xAA" * 16)
    assert len(payload) == 120
    auth = jlp.unpack_auth_v2(payload)
    assert auth["worker_name"] == "1Worker"
    assert auth["timestamp_ms"] == 123456789
    assert auth["nonce"] == b"\xAA" * 16


def test_work_assignment_layout():
    pub = bytes.fromhex("02" + "11" * 32)
    wa = jlp.pack_work_assignment(pub, 0x1000, 0x2000, 24, 42, 1, 5, 9)
    assert len(wa) == 126
    # manual unpack per spec offsets
    assert wa[0:33] == pub
    assert int.from_bytes(wa[33:65], "big") == 0x1000
    assert int.from_bytes(wa[65:97], "big") == 0x2000
    (dp_bits,) = struct.unpack_from("<I", wa, 97)
    (work_id,) = struct.unpack_from("<Q", wa, 101)
    assert wa[109] == 1
    (oa,) = struct.unpack_from("<Q", wa, 110)
    (ob,) = struct.unpack_from("<Q", wa, 118)
    assert (dp_bits, work_id, oa, ob) == (24, 42, 5, 9)


def test_dp_v2_batch_roundtrip():
    rec = struct.pack("<QI32s32sBB", 7, 3,
                      b"\x11" * 32, b"\x22" * 32, 1, 24)
    assert len(rec) == 78
    batch = struct.pack("<I", 1) + rec
    dps = jlp.iter_dp_batch(batch, v3=False)
    assert len(dps) == 1
    d = dps[0]
    assert d["work_id"] == 7 and d["sequence"] == 3
    assert d["x"] == b"\x11" * 32 and d["d"] == b"\x22" * 32
    assert d["type"] == 1 and d["dp_bits"] == 24


def test_dp_v3_batch_roundtrip():
    rec = struct.pack("<QI32s32sBB32sI", 9, 0,
                      b"\x33" * 32, b"\x44" * 32, 0, 24,
                      b"\x55" * 32, 12)
    assert len(rec) == 114
    batch = struct.pack("<I", 1) + rec
    dps = jlp.iter_dp_batch(batch, v3=True)
    assert dps[0]["ckpt_root"] == b"\x55" * 32
    assert dps[0]["n_segments"] == 12


def test_pool_stats_layout():
    s = jlp.pack_pool_stats(1000, 5, 3, 2.5, 0.4, 400, 3600)
    assert len(s) == 36
    (td, tw, aw, rate, share, yd, up) = struct.unpack("<QIIffQI", s)
    assert (td, tw, aw, yd, up) == (1000, 5, 3, 400, 3600)
    assert abs(rate - 2.5) < 1e-6 and abs(share - 0.4) < 1e-6


def test_auth_ok_size():
    assert len(jlp.pack_auth_ok()) == 388


def test_maintenance_size():
    assert len(jlp.pack_maintenance(1, 60, "hi")) == 262
