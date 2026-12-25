"""Executable bilateral lifecycle model, backed only by disposable SQLite files."""
import concurrent.futures
import contextlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

V = json.loads(Path(__file__).with_name("m3.5.json").read_text())
USER = V["user"]
DEVICE = USER["login_sid"]
CLIENT = USER["client_id"]


class Receiver:
    def __init__(self, path):
        self.path = path
        with self.transaction() as db:
            db.executescript("""
              CREATE TABLE IF NOT EXISTS identities(
                member INTEGER PRIMARY KEY, iss TEXT, sub TEXT, UNIQUE(iss,sub));
              CREATE TABLE IF NOT EXISTS spent(
                role TEXT, issuer TEXT, jti TEXT, PRIMARY KEY(role,issuer,jti));
              CREATE TABLE IF NOT EXISTS receipts(seq INTEGER PRIMARY KEY, id TEXT UNIQUE, body TEXT);
              CREATE TABLE IF NOT EXISTS denied(sid TEXT PRIMARY KEY);
              CREATE TABLE IF NOT EXISTS versions(client TEXT PRIMARY KEY, generation INTEGER);
              CREATE TABLE IF NOT EXISTS grants(
                member INTEGER, sid TEXT, client TEXT, generation INTEGER);
            """)

    @contextlib.contextmanager
    def transaction(self):
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def resolve(db, iss, sub):
        db.execute("INSERT OR IGNORE INTO identities(iss,sub) VALUES(?,?)", (iss, sub))
        return db.execute("SELECT member FROM identities WHERE iss=? AND sub=?", (iss, sub)).fetchone()[0]

    def web(self, iss=USER["iss"], sub=USER["sub"]):
        with self.transaction() as db:
            return self.resolve(db, iss, sub)

    def exchange(self, user_id, client_id):
        # The second insertion must roll back the first on conflict.
        try:
            with self.transaction() as db:
                db.executemany("INSERT INTO spent VALUES(?,?,?)", [
                    ("client", CLIENT, client_id), ("user", USER["iss"], user_id)])
        except sqlite3.IntegrityError:
            return None
        with self.transaction() as db:
            return self.resolve(db, USER["iss"], USER["sub"])

    def receive(self, event):
        # Single registered stream and subject. The issuer and target are pinned.
        if event["iss"] != USER["iss"] or event["sub"] != USER["sub"] or event["profile"] != V["version"]:
            return "forbidden"
        seq, eid = event["seq"], event["event_id"]
        body = json.dumps(event, sort_keys=True)
        with self.transaction() as db:
            old = db.execute("SELECT body FROM receipts WHERE id=? OR seq=?", (eid, seq)).fetchall()
            if old:
                return "duplicate" if old == [(body,)] else "conflict"
            db.execute("INSERT INTO receipts VALUES(?,?,?)", (seq, eid, body))
            if event["type"] == "login.revoked":
                sid = event["login_sid"]
                db.execute("INSERT OR IGNORE INTO denied VALUES(?)", (sid,))
                db.execute("DELETE FROM grants WHERE sid=?", (sid,))
            elif event["type"] == "delegation.changed" and event["resource"] == USER["resource"]:
                pair = (event["client_id"], event["generation"])
                db.execute("""INSERT INTO versions VALUES(?,?) ON CONFLICT(client)
                              DO UPDATE SET generation=max(generation,excluded.generation)""", pair)
                db.execute("DELETE FROM grants WHERE client=? AND generation<?", pair)
            else:
                raise ValueError("unsupported fixture event")
            return "applied"

    def eligible(self, sid, client, generation, *, online=True, active=True, current=5):
        # Online check is indispensable, including when the inbox has no visible gap.
        if not online or not active or current != generation:
            return False
        with self.transaction() as db:
            return not db.execute("""
              SELECT (SELECT count(*) != coalesce(max(seq),0) FROM receipts)
                OR EXISTS(SELECT 1 FROM denied WHERE sid=?)
                OR EXISTS(SELECT 1 FROM versions WHERE client=? AND generation>?)
            """, (sid, client, generation)).fetchone()[0]


class DirectState(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "receiver.sqlite"
        self.rp = Receiver(self.path)

    def test_first_use_and_replay_after_restart(self):
        u, c = USER["jti"], V["client"]["jti"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            first = [pool.submit(self.rp.exchange, u, c) for _ in range(4)]
            web = pool.submit(self.rp.web).result()
            self.assertEqual([f.result() for f in first].count(web), 1)
        rp = Receiver(self.path)
        self.assertIsNone(rp.exchange(u, "new-client"))
        self.assertIsNone(rp.exchange("new-user", c))
        self.assertEqual(rp.exchange("new-user", "new-client"), web)
        self.assertNotEqual(rp.web(sub=USER["sub"].lower()), web)
        self.assertNotEqual(rp.web(iss=V["enterprise"]["issuer"]), web)

    def test_outage_gap_redelivery_and_restore(self):
        rp = self.rp
        with rp.transaction() as db:
            db.executemany("INSERT INTO grants VALUES(1,?,?,5)",
                           [(DEVICE, CLIENT), ("B", CLIENT), ("B", "other")])
        self.assertFalse(rp.eligible(DEVICE, CLIENT, 5, online=False))
        self.assertFalse(rp.eligible(DEVICE, CLIENT, 5, active=False))
        revoke = dict(V["event"], seq=2, event_id="two")
        logout = {k: revoke[k] for k in ("iss", "sub", "profile", "occurred_at")}
        logout.update(type="login.revoked", seq=1, event_id="one", login_sid=DEVICE)
        self.assertEqual(rp.receive(dict(revoke, iss="https://other.example.test")), "forbidden")
        self.assertEqual(rp.receive(revoke), "applied")
        self.assertFalse(rp.eligible("B", "other", 5))  # gap
        rp = Receiver(self.path)
        self.assertEqual(rp.receive(revoke), "duplicate")
        self.assertEqual(rp.receive(dict(revoke, generation=7)), "conflict")
        self.assertEqual(rp.receive(dict(revoke, event_id="collision")), "conflict")
        self.assertEqual(rp.receive(logout), "applied")
        with rp.transaction() as db:  # receipt evidence before any further protected read
            self.assertEqual(db.execute("SELECT count(*) FROM receipts").fetchone(), (2,))
            self.assertEqual(db.execute("SELECT sid,client FROM grants").fetchall(), [("B", "other")])
        self.assertEqual(rp.receive(dict(revoke, seq=3, event_id="restore", generation=7)), "applied")
        self.assertTrue(rp.eligible("B", "other", 5))
        self.assertFalse(rp.eligible("B", CLIENT, 5))
        self.assertFalse(rp.eligible(DEVICE, CLIENT, 7, current=7))
        self.assertTrue(rp.eligible("B", CLIENT, 7, current=7))


if __name__ == "__main__":
    unittest.main()
