"""End-to-end tests: DPStore collision -> key recovery, and a live
in-process JLP handshake against PoolServer on localhost."""

import asyncio
import os
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import coincurve
from coincurve import PrivateKey

from kpool import jlp, crypto
from kpool.assigner import Assigner
from kpool.dpstore import DPStore
from kpool.puzzles import get_puzzle
from kpool.ledger import SqliteLedger
from kpool.server import PoolServer


def _x_of_scalar(k: int) -> bytes:
    """X coordinate (32B) of k*G."""
    pub = PrivateKey((k % crypto.N).to_bytes(32, "big")).public_key
    uncomp = pub.format(compressed=False)  # 04 || x || y
    return uncomp[1:33]


def _point_scalar(k: int):
    return PrivateKey((k % crypto.N).to_bytes(32, "big")).public_key


def make_puzzle_small():
    """A tiny synthetic 'puzzle' for fast tests: range [1, 2^16)."""
    k = 0x1234
    pub = _point_scalar(k).format(compressed=True)
    return {"n": 16, "address": "test", "pubkey": pub,
            "hash160": None, "range_start": 1, "range_end": (1 << 16) - 1,
            "_k": k}


def test_collision_recovers_key():
    """Two opposite-side DPs on the same X must recover the privkey."""
    p = make_puzzle_small()
    k = p["_k"]
    assigner = Assigner(p, chunk_bits=8, window_bits=4, dp_bits=8)
    store = DPStore(assigner, p["pubkey"])

    # worker A gets TAME, worker B gets WILD
    a_tame = assigner.assign("workerA", prefer_type=1)
    b_wild = assigner.assign("workerB", prefer_type=2)
    recA = assigner.record_for(a_tame["work_id"])
    recB = assigner.record_for(b_wild["work_id"])

    # choose walked distances so the two walks land on the same point:
    # tame scalar: t0 + d_t ; wild scalar: k + w0 + d_w  (equal mod n)
    t0 = recA["tame_base"]
    w0 = recB["wild_base"]
    d_w = 500
    d_t = (k + w0 + d_w - t0) % crypto.N
    assert d_t < (1 << 40) and d_w < (1 << 40)

    x = _x_of_scalar((t0 + d_t) % crypto.N)
    assert _x_of_scalar((k + w0 + d_w) % crypto.N) == x

    dp_tame = {"work_id": a_tame["work_id"], "sequence": 0, "x": x,
               "d": d_t.to_bytes(32, "big"), "type": 0, "dp_bits": 8}
    dp_wild = {"work_id": b_wild["work_id"], "sequence": 0, "x": x,
               "d": d_w.to_bytes(32, "big"), "type": 1, "dp_bits": 8}

    acc1, sol1 = store.ingest("workerA", [dp_tame], a_tame["work_id"])
    assert acc1 == 1 and sol1 is None
    acc2, sol2 = store.ingest("workerB", [dp_wild], b_wild["work_id"])
    assert acc2 == 1
    assert sol2 == k, f"recovered {sol2:#x}, expected {k:#x}"


def test_sequence_window_rejects_replay():
    p = make_puzzle_small()
    assigner = Assigner(p, chunk_bits=8, window_bits=4)
    store = DPStore(assigner, p["pubkey"])
    a = assigner.assign("w", prefer_type=1)
    dp = {"work_id": a["work_id"], "sequence": 5, "x": b"\x00" * 32,
          "d": (1).to_bytes(32, "big"), "type": 0, "dp_bits": 8}
    assert store.ingest("w", [dp], a["work_id"])[0] == 1
    # replay same seq -> rejected by window? seq 5 == high -> accepted once;
    # an *old* seq far below high is rejected:
    dp_old = dict(dp, sequence=0)
    # high is 5, window is 1024 -> seq 0 still inside window; use big gap:
    dp_new = dict(dp, sequence=5000)
    assert store.ingest("w", [dp_new], a["work_id"])[0] == 1
    dp_ancient = dict(dp, sequence=100)  # 100 <= 5000-1024? no, inside
    # force rejection: seq below high-1024
    dp_replay = dict(dp, sequence=4900 - 2000)
    assert store.ingest("w", [dp_replay], a["work_id"])[0] == 0


def test_wrong_type_dp_rejected():
    p = make_puzzle_small()
    assigner = Assigner(p, chunk_bits=8, window_bits=4)
    store = DPStore(assigner, p["pubkey"])
    a = assigner.assign("w", prefer_type=1)  # TAME -> expects dp type 0
    dp = {"work_id": a["work_id"], "sequence": 0, "x": b"\x11" * 32,
          "d": (1).to_bytes(32, "big"), "type": 1, "dp_bits": 8}  # wild!
    assert store.ingest("w", [dp], a["work_id"])[0] == 0


# ---- live server smoke test -------------------------------------------------

def _jlp_client_roundtrip(port: int):
    """Minimal JLP client: auth, work_req, one dp batch, stats_req."""
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    f = s.makefile("rwb")

    def send(mtype, payload=b"", flags=4):
        f.write(jlp.pack_header(mtype, payload, flags=flags))
        f.flush()

    def recv():
        hdr = f.read(8)
        mtype, flags, size = jlp.unpack_header(hdr)
        payload = f.read(size) if size else b""
        return mtype, payload

    # AUTH
    name = b"1TestWorkerAddr".ljust(64, b"\x00")
    auth = struct.pack("<64s32sQ16s", name, b"\x00" * 32,
                       int(time.time() * 1000), os.urandom(16))
    send(jlp.AUTH, auth, flags=4)
    mtype, payload = recv()
    assert mtype == jlp.AUTH_OK, (mtype, payload)

    # WORK_REQ
    send(jlp.WORK_REQ)
    mtype, payload = recv()
    assert mtype == jlp.WORK_ASN and len(payload) == 126

    # STATS_REQ
    send(jlp.STATS_REQ)
    mtype, payload = recv()
    assert mtype == jlp.STATS_RSP and len(payload) == 36

    # PING
    send(jlp.PING)
    mtype, payload = recv()
    assert mtype == jlp.PONG

    s.close()


def test_live_server_handshake():
    p = make_puzzle_small()
    ledger = SqliteLedger(":memory:")
    assigner = Assigner(p, chunk_bits=8, window_bits=4)
    store = DPStore(assigner, p["pubkey"])
    server = PoolServer(p, assigner, store, ledger, dp_bits=8)

    async def run():
        srv = await server.start("127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        await asyncio.get_event_loop().run_in_executor(
            None, _jlp_client_roundtrip, port)
        srv.close()
        await srv.wait_closed()

    asyncio.run(run())


if __name__ == "__main__":
    test_collision_recovers_key()
    test_sequence_window_rejects_replay()
    test_wrong_type_dp_rejected()
    test_live_server_handshake()
    print("all e2e tests passed")
