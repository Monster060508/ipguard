"""测试公共环境：必须在导入 core.* / app 之前 import。

用临时库 + 关闭后台线程，保证测试不碰真实 data/ipguard.db。
"""
import atexit
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

os.environ["IPGUARD_NO_WORKERS"] = "1"
_TMPDIR = tempfile.mkdtemp(prefix="ipguard-test-")
os.environ["IPGUARD_DB"] = os.path.join(_TMPDIR, "test.db")

atexit.register(shutil.rmtree, _TMPDIR, True)

TABLES = ("conflicts", "hosts", "events", "metrics", "neighbors", "watches", "vlans")


def reset_db():
    from core import db
    db.init()
    with db.transaction() as conn:
        for table in TABLES:
            conn.execute("DELETE FROM %s" % table)


def add_vlan(**kw):
    from core import db
    row = {
        "name": "t", "vid": 101, "parent": "eth1", "iface": "eth1.101",
        "conname": "t", "subnet": "192.168.101.0/24", "probe_ip": "192.168.101.2",
        "managed": 1, "enabled": 1, "scan_interval": 15,
    }
    row.update(kw)
    if db.query_one("SELECT 1 FROM vlans WHERE iface=?", (row["iface"],)):
        row["iface"] = "%s-%d" % (row["iface"], db.query_one(
            "SELECT COALESCE(MAX(id), 0) + 1 AS n FROM vlans")["n"])
    with db.transaction() as conn:
        cur = conn.execute(
            """INSERT INTO vlans(name, vid, parent, iface, conname, subnet, probe_ip,
                                 managed, enabled, scan_interval, created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (row["name"], row["vid"], row["parent"], row["iface"], row["conname"],
             row["subnet"], row["probe_ip"], row["managed"], row["enabled"],
             row["scan_interval"], 0))
        return cur.lastrowid
