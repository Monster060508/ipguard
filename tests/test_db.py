import time
import unittest

import support

from core import db


class DbTest(unittest.TestCase):
    def setUp(self):
        support.reset_db()

    def test_init_idempotent(self):
        db.init()
        db.init()
        tables = {r["name"] for r in db.query(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("conflicts", tables)

    def test_partial_unique_index_blocks_duplicate_open(self):
        support.add_vlan()
        now = time.time()
        with self.assertRaises(Exception):
            with db.transaction() as conn:
                for _ in range(2):
                    conn.execute(
                        """INSERT INTO conflicts(vlan_id, ip, macs, status, first_seen, last_seen)
                           VALUES(1, '10.0.0.5', '[]', 'open', ?, ?)""", (now, now))

    def test_resolved_rows_do_not_block_new_open(self):
        support.add_vlan()
        now = time.time()
        db.execute("""INSERT INTO conflicts(vlan_id, ip, macs, status, first_seen, last_seen)
                      VALUES(1, '10.0.0.5', '[]', 'resolved', ?, ?)""", (now, now))
        db.execute("""INSERT INTO conflicts(vlan_id, ip, macs, status, first_seen, last_seen)
                      VALUES(1, '10.0.0.5', '[]', 'open', ?, ?)""", (now, now))
        self.assertEqual(db.query_one("SELECT COUNT(*) c FROM conflicts")["c"], 2)

    def test_dedupe_keeps_latest(self):
        support.add_vlan()
        now = time.time()
        with db.transaction() as conn:
            conn.execute("DROP INDEX IF EXISTS uq_conflict_open")
            for _ in range(3):
                conn.execute(
                    """INSERT INTO conflicts(vlan_id, ip, macs, status, first_seen, last_seen)
                       VALUES(1, '10.0.0.6', '[]', 'open', ?, ?)""", (now, now))
            conn.execute(
                """INSERT INTO conflicts(vlan_id, ip, macs, status, first_seen, last_seen)
                   VALUES(1, '10.0.0.6', '[]', 'acked', ?, ?)""", (now, now))
        db.init()
        left = db.query("SELECT * FROM conflicts WHERE status IN ('open','acked')")
        self.assertEqual(len(left), 1)
        self.assertEqual(left[0]["id"], db.query_one(
            "SELECT MAX(id) m FROM conflicts")["m"])
        self.assertEqual(db.query_one(
            "SELECT COUNT(*) c FROM conflicts WHERE status='resolved'")["c"], 3)

    def test_transaction_rollback(self):
        with self.assertRaises(RuntimeError):
            with db.transaction() as conn:
                conn.execute(
                    "INSERT INTO events(ts,level,type,message) VALUES(?,?,?,?)",
                    (time.time(), "info", "x", "y"))
                raise RuntimeError("boom")
        self.assertEqual(db.query_one("SELECT COUNT(*) c FROM events")["c"], 0)

    def test_prune_removes_expired(self):
        old = time.time() - 3 * 86400
        with db.transaction() as conn:
            for _ in range(3):
                conn.execute("INSERT INTO metrics(ts,vlan_id,online,conflicts) VALUES(?,?,?,?)",
                             (old, 1, 0, 0))
        db.prune()
        self.assertEqual(db.query_one("SELECT COUNT(*) c FROM metrics")["c"], 0)


if __name__ == "__main__":
    unittest.main()
