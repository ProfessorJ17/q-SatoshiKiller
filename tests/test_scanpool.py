"""Scan pool + ledger v2 tests."""

import asyncio
import json
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kpool.ledger import SqliteLedger
from kpool.sources import SourceRegistry
from kpool.scanserver import ScanPoolServer, p2pkh_addresses
from kpool import crypto


def test_ledger_hit_shares_only_active_workers():
    import json as j
    import time
    led = SqliteLedger(":memory:")
    led.credit("scan", "alice", 100)
    led.credit("scan", "bob", 300)
    led.credit("kangaroo", "carol", 999)   # different pool, must not count

    # hit #1: everyone ever active shares (no previous hit)
    hid1 = led.record_hit("scan", "t1", "aa" * 32, "1A", 100)
    shares1 = j.loads(led._db.execute(
        "SELECT eligible FROM hits WHERE id=?", (hid1,)).fetchone()[0])
    assert set(shares1) == {"alice", "bob"}
    assert abs(shares1["bob"] - 0.75) < 1e-9

    # after hit #1: alice keeps working, bob goes silent (last_seen before hit1)
    led.credit("scan", "alice", 50)
    hit1_ts = led._db.execute(
        "SELECT ts FROM hits WHERE id=?", (hid1,)).fetchone()[0]
    led._db.execute("UPDATE workers SET last_seen=? "
                    "WHERE pool='scan' AND worker='bob'", (hit1_ts - 1,))
    led._db.commit()

    hid2 = led.record_hit("scan", "t2", "bb" * 32, "1B", 200)
    shares2 = j.loads(led._db.execute(
        "SELECT eligible FROM hits WHERE id=?", (hid2,)).fetchone()[0])
    assert "bob" not in shares2
    assert abs(sum(shares2.values()) - 1.0) < 1e-9
    # period_units reset for the whole pool
    r = led._db.execute(
        "SELECT period_units FROM workers WHERE pool='scan' AND worker='alice'"
    ).fetchone()
    assert r[0] == 0


def test_p2pkh_addresses_known_vector():
    # privkey=1 compressed P2PKH is a well-known address
    addrs = p2pkh_addresses(1)
    assert "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH" in addrs  # uncompressed
    assert "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm" in addrs  # compressed


def test_source_gap_tracking():
    reg = SourceRegistry(None)
    reg.add_source("t", "", [["0", "1000"]])
    # nothing scanned -> first assignment near cursor 0
    a = reg.next_assignment("t", [], 100, cursor=0)
    assert a == (0, 100)
    # mark [0,100) scanned -> next gap starts at 100
    a2 = reg.next_assignment("t", [(0, 100)], 100, cursor=0)
    assert a2 == (100, 200)
    # scan everything -> exhausted
    a3 = reg.next_assignment("t", [(0, 1000)], 100, cursor=0)
    assert a3 is None
    # rotation: cursor picks different windows
    r1 = reg.next_assignment("t", [], 100, cursor=500)
    assert r1[0] >= 500


def _scan_client(port, worker, msgs):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    f = s.makefile("rwb")

    def send(o):
        f.write((json.dumps(o) + "\n").encode()); f.flush()

    def recv():
        return json.loads(f.readline())

    for m in msgs:
        send(m)
        msgs_out = recv()
    s.close()
    return msgs_out


def test_scan_server_e2e():
    led = SqliteLedger(":memory:")
    reg = SourceRegistry(None)
    reg.add_source("t", "", [["0", "100000"]])

    # fake balance: only privkey 42's address has funds
    def bal(addr):
        # derive which privkey this address belongs to is overkill; instead
        # return balance only for the address of k=42
        from kpool.scanserver import p2pkh_addresses
        for k in (41, 42, 43):
            if addr in p2pkh_addresses(k):
                return 12345 if k == 42 else 0
        return 0

    srv = ScanPoolServer(led, reg, unit_keys=1000, balance_fn=bal)

    async def run():
        s = await srv.start("127.0.0.1", 0)
        port = s.sockets[0].getsockname()[1]
        await asyncio.get_event_loop().run_in_executor(None, _e2e_client, port)
        s.close(); await s.wait_closed()

    asyncio.run(run())


def _e2e_client(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=15)
    f = s.makefile("rwb")

    def send(o):
        f.write((json.dumps(o) + "\n").encode()); f.flush()

    def recv():
        return json.loads(f.readline())

    send({"op": "hello", "worker": "1TestAddr"})
    assert recv()["op"] == "hello_ok"
    send({"op": "sources"})
    src = recv()
    item = next(i for i in src["items"] if i["name"] == "t")
    assert item["keys_total"] == 100000
    send({"op": "work", "source": "t"})
    a = recv()
    assert a["op"] == "assignment"
    start, end = int(a["start"]), int(a["end"])
    assert start == 0 and end == 1000
    send({"op": "unit_done", "source": "t", "start": start, "end": end})
    assert recv()["op"] == "credited"
    # coverage now shows progress
    send({"op": "sources"})
    items = recv()["items"]
    assert next(i for i in items if i["name"] == "t")["keys_scanned"] == 1000
    # hit on privkey 42 (inside scanned range, but hits are independent)
    send({"op": "hit", "privkey_hex": f"{42:064x}"})
    hr = recv()
    assert hr["ok"] is True and hr["amount_sats"] == 12345
    # fake hit must fail
    send({"op": "hit", "privkey_hex": f"{43:064x}"})
    assert recv()["ok"] is False
    # stats
    send({"op": "stats"})
    st = recv()
    assert st["units"] == 1000
    s.close()


if __name__ == "__main__":
    test_ledger_hit_shares_only_active_workers()
    test_p2pkh_addresses_known_vector()
    test_source_gap_tracking()
    test_scan_server_e2e()
    print("scan tests passed")
