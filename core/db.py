"""SQLite 存储层：连接、建表、简易查询封装"""
import contextlib
import os
import sqlite3
import threading
import time

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.environ.get("IPGUARD_DB", os.path.join(BASE_DIR, "data", "ipguard.db"))

_lock = threading.RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS vlans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    vid         INTEGER NOT NULL,
    parent      TEXT    NOT NULL,
    iface       TEXT    NOT NULL UNIQUE,
    conname     TEXT,
    subnet      TEXT    NOT NULL,
    probe_ip    TEXT    NOT NULL,
    managed     INTEGER NOT NULL DEFAULT 1,
    enabled     INTEGER NOT NULL DEFAULT 1,
    scan_interval INTEGER NOT NULL DEFAULT 15,
    created_at  REAL    NOT NULL,
    last_scan_at REAL,
    last_error  TEXT
);

CREATE TABLE IF NOT EXISTS hosts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    vlan_id     INTEGER NOT NULL,
    ip          TEXT    NOT NULL,
    mac         TEXT    NOT NULL,
    hostname    TEXT,
    vendor      TEXT,
    online      INTEGER NOT NULL DEFAULT 1,
    first_seen  REAL    NOT NULL,
    last_seen   REAL    NOT NULL,
    seen_count  INTEGER NOT NULL DEFAULT 1,
    UNIQUE(vlan_id, ip, mac)
);
CREATE INDEX IF NOT EXISTS idx_hosts_vlan ON hosts(vlan_id);
CREATE INDEX IF NOT EXISTS idx_hosts_vlan_seen ON hosts(vlan_id, last_seen);
CREATE INDEX IF NOT EXISTS idx_hosts_vlan_online ON hosts(vlan_id, online);
CREATE INDEX IF NOT EXISTS idx_hosts_vlan_hostname ON hosts(vlan_id, hostname);

CREATE TABLE IF NOT EXISTS conflicts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    vlan_id     INTEGER NOT NULL,
    ip          TEXT    NOT NULL,
    macs        TEXT    NOT NULL,
    status      TEXT    NOT NULL DEFAULT 'open',
    severity    TEXT    NOT NULL DEFAULT 'critical',
    hits        INTEGER NOT NULL DEFAULT 1,
    first_seen  REAL    NOT NULL,
    last_seen   REAL    NOT NULL,
    acked_at    REAL,
    kill_mac      TEXT,
    kill_enabled  INTEGER NOT NULL DEFAULT 0,
    kill_started  REAL
);
CREATE INDEX IF NOT EXISTS idx_conflict_status ON conflicts(status);
CREATE INDEX IF NOT EXISTS idx_conflict_vlan ON conflicts(vlan_id);
CREATE INDEX IF NOT EXISTS idx_conflict_vlan_status ON conflicts(vlan_id, status, last_seen);
CREATE INDEX IF NOT EXISTS idx_conflict_kill ON conflicts(kill_enabled);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL    NOT NULL,
    level       TEXT    NOT NULL,
    type        TEXT    NOT NULL,
    vlan_id     INTEGER,
    ip          TEXT,
    message     TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_type_ip_ts ON events(type, ip, ts);
CREATE INDEX IF NOT EXISTS idx_events_level_ts ON events(level, ts);

CREATE TABLE IF NOT EXISTS watches (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    vlan_id     INTEGER NOT NULL,
    ip          TEXT    NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  REAL    NOT NULL,
    UNIQUE(vlan_id, ip)
);
CREATE INDEX IF NOT EXISTS idx_watches_vlan_enabled ON watches(vlan_id, enabled);

CREATE TABLE IF NOT EXISTS metrics (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL    NOT NULL,
    vlan_id     INTEGER,
    online      INTEGER NOT NULL DEFAULT 0,
    conflicts   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(ts);
CREATE INDEX IF NOT EXISTS idx_metrics_vlan_ts ON metrics(vlan_id, ts);

CREATE TABLE IF NOT EXISTS settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS neighbors (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    vlan_id     INTEGER,
    iface       TEXT    NOT NULL,
    protocol    TEXT    NOT NULL DEFAULT 'lldp',
    src_mac     TEXT,
    chassis_id  TEXT,
    system_name TEXT,
    system_desc TEXT,
    platform    TEXT,
    capability  TEXT,
    os_type     TEXT,
    mgmt_ip     TEXT,
    port_id     TEXT,
    port_desc   TEXT,
    native_vlan INTEGER,
    online      INTEGER NOT NULL DEFAULT 1,
    first_seen  REAL    NOT NULL,
    last_seen   REAL    NOT NULL,
    seen_count  INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_neighbors_iface ON neighbors(iface);
CREATE INDEX IF NOT EXISTS idx_neighbors_online ON neighbors(online);
"""


def connect():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=20000")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA wal_autocheckpoint=1000")
    return conn


# 老库平滑加列（冲突处置相关字段）
MIGRATIONS = [
    ("conflicts", "kill_mac", "TEXT"),
    ("conflicts", "kill_enabled", "INTEGER NOT NULL DEFAULT 0"),
    ("conflicts", "kill_started", "REAL"),
    ("hosts", "hostname", "TEXT"),
    ("neighbors", "os_type", "TEXT"),
]


CONFLICT_OPEN_INDEX = """
CREATE UNIQUE INDEX IF NOT EXISTS uq_conflict_open
    ON conflicts(vlan_id, ip) WHERE status IN ('open','acked')
"""

NEIGHBOR_UNIQUE_INDEX = """
CREATE UNIQUE INDEX IF NOT EXISTS uq_neighbor_ident
    ON neighbors(iface, system_name, mgmt_ip, port_id)
"""


def _dedupe(conn):
    """清理历史重复行，必须在建唯一索引之前执行。

    - 同一 (vlan_id, ip) 的多条 open/acked 冲突只保留最新一条，其余置 resolved；
    - 邻居按 (iface, system_name, mgmt_ip, port_id) 只保留最新一条。
    """
    now = time.time()
    conn.execute(
        """UPDATE conflicts SET status='resolved', last_seen=MAX(last_seen, ?)
           WHERE status IN ('open','acked') AND id NOT IN (
               SELECT MAX(id) FROM conflicts
               WHERE status IN ('open','acked') GROUP BY vlan_id, ip)""", (now,))
    conn.execute(
        """DELETE FROM neighbors WHERE id NOT IN (
               SELECT MAX(id) FROM neighbors
               GROUP BY iface, system_name, mgmt_ip, port_id)""")


def init():
    with _lock, connect() as conn:
        conn.executescript(SCHEMA)
        for table, col, decl in MIGRATIONS:
            cols = [r["name"] for r in conn.execute("PRAGMA table_info(%s)" % table)]
            if col not in cols:
                conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, col, decl))
        _dedupe(conn)
        conn.execute(CONFLICT_OPEN_INDEX)
        conn.execute(NEIGHBOR_UNIQUE_INDEX)
        conn.commit()
    _seed()


def _seed():
    """首次启动时，把已存在的 VLAN 子接口纳入管理（不重建）"""
    with _lock, connect() as conn:
        if conn.execute("SELECT COUNT(*) c FROM vlans").fetchone()["c"]:
            return
        if not os.path.exists("/sys/class/net/eth1.10"):
            return
        conn.execute(
            """INSERT INTO vlans(name, vid, parent, iface, conname, subnet, probe_ip,
                                 managed, enabled, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            ("VLAN10-业务", 10, "eth1", "eth1.10", "vlan10",
             "192.168.12.0/24", "192.168.12.2", 0, 1, time.time()),
        )
        conn.commit()
        conn.execute(
            "INSERT INTO events(ts, level, type, vlan_id, ip, message) VALUES (?,?,?,?,?,?)",
            (time.time(), "info", "vlan_adopt", None, None, "已接管现存接口 eth1.10 (VLAN 10)"),
        )
        conn.commit()


def query(sql, args=()):
    with _lock, connect() as conn:
        return [dict(r) for r in conn.execute(sql, args).fetchall()]


def query_one(sql, args=()):
    rows = query(sql, args)
    return rows[0] if rows else None


def execute(sql, args=()):
    with _lock, connect() as conn:
        cur = conn.execute(sql, args)
        conn.commit()
        return cur.lastrowid


def executemany(sql, seq):
    with _lock, connect() as conn:
        conn.executemany(sql, seq)
        conn.commit()


@contextlib.contextmanager
def transaction():
    """在单个连接/事务内批量执行；异常回滚，成功一次提交。

    用法：
        with db.transaction() as conn:
            conn.execute(...)
            conn.executemany(...)
    """
    with _lock:
        conn = connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def get_setting(key, default=None):
    row = query_one("SELECT value FROM settings WHERE key=?", (key,))
    return row["value"] if row else default


def set_setting(key, value):
    execute("INSERT INTO settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


def add_event(level, type_, message, vlan_id=None, ip=None):
    execute("INSERT INTO events(ts,level,type,vlan_id,ip,message) VALUES(?,?,?,?,?,?)",
            (time.time(), level, type_, vlan_id, ip, message))


def add_metric(vlan_id, online, conflicts):
    execute("INSERT INTO metrics(ts,vlan_id,online,conflicts) VALUES(?,?,?,?)",
            (time.time(), vlan_id, online, conflicts))


def _prune_batched(conn, sql, args, batch=5000, max_rounds=20):
    """按批删除，避免一次 DELETE 长时间持有写锁。"""
    for _ in range(max_rounds):
        cur = conn.execute(sql + " LIMIT %d" % batch, args)
        if cur.rowcount < batch:
            break


def prune():
    now = time.time()
    with _lock, connect() as conn:
        _prune_batched(conn, "DELETE FROM metrics WHERE ts < ?", (now - 24 * 3600,))
        _prune_batched(conn, "DELETE FROM events WHERE ts < ?", (now - 7 * 86400,))
        _prune_batched(conn, "DELETE FROM conflicts WHERE status='resolved' AND last_seen < ?",
                       (now - 2 * 86400,))
        _prune_batched(conn, "DELETE FROM neighbors WHERE online=0 AND last_seen < ?",
                       (now - 7 * 86400,))
        conn.commit()
