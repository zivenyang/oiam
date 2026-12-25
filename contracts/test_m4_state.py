"""Single-relationship SQLite model of the direct receiver, never a runtime service."""
import concurrent.futures
import contextlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from test_m4_direct import digest, select

V = json.loads(Path(__file__).with_name("m4-direct.json").read_text())
STEP = V["draft"]["steps"][1]
KEY = STEP["constraints"]["idempotency_key"]
EVENT = V["identity-events"]["request"]
BINDING = select(EVENT, "profile iss sub client_id resource")


class DirectWriteState(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name, "receiver.sqlite")
        with self.transaction() as db:
            db.executescript("""
                CREATE TABLE effects(business_key TEXT,operation_id TEXT);
                CREATE TABLE receipts(business_key TEXT PRIMARY KEY,request_hash TEXT,receipt TEXT);
                CREATE TABLE inbox(seq INTEGER PRIMARY KEY,event_id TEXT UNIQUE,body_hash TEXT);
                CREATE TABLE policy(watermark INTEGER,head INTEGER,generation INTEGER);
                INSERT INTO policy VALUES(8,8,4);
            """)

    @contextlib.contextmanager
    def transaction(self):
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            yield db

    def receive(self, event):
        if select(event, "profile iss sub client_id resource") != BINDING:
            return "forbidden"
        assert event["type"] == "family.changed" and event["family"] == "draft"
        seq, eid, body = event["seq"], event["event_id"], digest(event)
        with self.transaction() as db:
            old = db.execute("SELECT body_hash FROM inbox WHERE seq=? OR event_id=?", (seq, eid)).fetchall()
            if old:
                return "duplicate" if old == [(body,)] else "conflict"
            db.execute("INSERT INTO inbox VALUES (?,?,?)", (seq, eid, body))
            watermark, = db.execute("SELECT watermark FROM policy").fetchone()
            while db.execute("SELECT 1 FROM inbox WHERE seq=?", (watermark + 1,)).fetchone():
                watermark += 1
            db.execute("UPDATE policy SET generation=max(generation,?), head=max(head,?), watermark=?",
                       (event["family_generation"], seq, watermark))
        return "applied"

    def submit(self, call, *, live=True, fail=False):
        # A single pinned actor, decision, step and local registration. No general MCP dispatcher.
        with self.transaction() as db:
            watermark, head, generation = db.execute("SELECT * FROM policy").fetchone()
            if not live or head != watermark or generation != V["state"]["family_generation"]:
                return "denied"
            old = db.execute("SELECT request_hash FROM receipts WHERE business_key=?", (KEY,)).fetchone()
            if old:
                return "replay" if old[0] == digest(call) else "conflict"
            if call != STEP["call"]:
                return "denied"
            receipt = STEP["receipt"]
            db.execute("INSERT INTO effects VALUES (?,?)", (KEY, receipt["operationId"]))
            if fail:
                raise RuntimeError("before commit")
            db.execute("INSERT INTO receipts VALUES (?,?,?)", (KEY, digest(call), json.dumps(receipt)))
        return "committed"

    def lookup(self, key):
        with self.transaction() as db:
            row = db.execute("SELECT receipt FROM receipts WHERE business_key=?", (key,)).fetchone()
            return json.loads(row[0]) if row else "unknown"

    def test_commit_and_loss(self):
        with self.assertRaises(RuntimeError):
            self.submit(STEP["call"], fail=True)
        self.assertEqual(self.lookup(KEY), "unknown")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(self.submit, [STEP["call"]] * 8))
        self.assertCountEqual(outcomes, ["committed"] + ["replay"] * 7)
        # Discard the response. Every query reopens the on-disk DB.
        self.assertEqual(self.lookup(V["result"]["request"]["idempotency_key"]), V["result"]["response"]["receipt"])
        self.assertEqual(self.lookup("new-key"), "unknown")
        self.assertEqual(self.submit(dict(STEP["call"], arguments={})), "conflict")
        self.assertEqual(self.submit(STEP["call"], live=False), "denied")
        with self.transaction() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM effects").fetchone(), (1,))

    def test_gap_and_restore(self):
        restore = dict(EVENT, event_id="write-event-10", seq=10, family_generation=6)
        self.assertEqual(self.receive(dict(EVENT, profile="yaji-direct-read-v1")), "forbidden")
        self.assertEqual(self.receive(restore), "applied")
        with self.transaction() as db:
            self.assertEqual(db.execute("SELECT * FROM policy").fetchone(), (8, 10, 6))
        self.assertEqual(self.submit(STEP["call"]), "denied")
        self.assertEqual(self.receive(EVENT), V["identity-events"]["response"]["result"])
        self.assertEqual(self.receive(EVENT), "duplicate")
        self.assertEqual(self.receive(dict(EVENT, family_generation=8)), "conflict")
        with self.transaction() as db:
            self.assertEqual(db.execute("SELECT * FROM policy").fetchone(), (10, 10, 6))
        self.assertEqual(self.submit(STEP["call"]), "denied")


if __name__ == "__main__":
    unittest.main()
