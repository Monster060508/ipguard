"""IPGuard - IP 冲突探测平台（Flask 后端）"""
import atexit
import ipaddress
import json
import os
import re
import shutil
import signal
import time

from flask import Flask, jsonify, request, send_from_directory

from core import db, hostname, log, scanner
from core import vlan as vlan_mod
from core.defender import Defender
from core.detector import Detector
from core.neighbor import NeighborWatcher

BASE = os.path.dirname(os.path.abspath(__file__))
PARENT_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")

app = Flask(__name__, static_folder=os.path.join(BASE, "static"), static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
app.json.ensure_ascii = False

db.init()
detector = Detector()
defender = Defender()
neighbor = NeighborWatcher()
log.get("app")

_workers_started = False


def start_workers():
    global _workers_started
    if _workers_started:
        return
    _workers_started = True
    detector.start()
    defender.start()
    neighbor.start()
    neighbor.backfill_platform()      # 历史邻居补型号（老数据只有 system_desc）
    neighbor.backfill_os_type()       # 历史邻居补系统类型


def stop_workers():
    for worker in (detector, defender, neighbor):
        try:
            worker.stop()
        except Exception:
            log.get("app").exception("停止后台线程失败")


def create_app(start_workers_=True):
    """初始化数据库并按需启动后台线程；测试可传 False 或用 IPGUARD_NO_WORKERS=1。"""
    db.init()
    if start_workers_ and os.environ.get("IPGUARD_NO_WORKERS") != "1":
        start_workers()
    return app


if os.environ.get("IPGUARD_NO_WORKERS") != "1":
    start_workers()
atexit.register(stop_workers)


# ------------------------------------------------------------------ helpers
def ok(data=None, **extra):
    payload = {"ok": True, "data": data}
    payload.update(extra)
    return jsonify(payload)


def fail(msg, code=400):
    return jsonify({"ok": False, "message": msg}), code


def body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def escape_like(q):
    return q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@app.errorhandler(404)
def not_found(_e):
    if request.path.startswith("/api/"):
        return fail("接口不存在", 404)
    return send_from_directory(app.static_folder, "index.html")


@app.errorhandler(Exception)
def on_error(e):
    from werkzeug.exceptions import HTTPException
    if isinstance(e, HTTPException):
        return fail(e.description or e.name, e.code)
    log.get("app").exception("未处理异常 %s %s", request.method, request.path)
    return fail("服务器内部错误", 500)


def vlan_stat(row):
    online = db.query_one("SELECT COUNT(*) c FROM hosts WHERE vlan_id=? AND online=1", (row["id"],))["c"]
    total = db.query_one("SELECT COUNT(*) c FROM hosts WHERE vlan_id=?", (row["id"],))["c"]
    conflicts = db.query_one(
        "SELECT COUNT(*) c FROM conflicts WHERE vlan_id=? AND status IN ('open','acked')", (row["id"],))["c"]
    out = dict(row)
    out.update({
        "online": online,
        "total_hosts": total,
        "conflicts": conflicts,
        "iface_state": vlan_mod.iface_state(row["iface"]),
        "iface_ip": vlan_mod.iface_ip(row["iface"]),
        "scanning": detector.is_scanning(row["id"]),
    })
    return out


# ------------------------------------------------------------------ 页面
@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/health")
def health():
    nstat = neighbor.stats()
    return ok({
        "uptime": int(time.time() - detector.started_at),
        "scan_count": detector.scan_count,
        "arp_scan": scanner.available(),
        "scan_mode": scanner.scan_mode(),
        "nmcli": bool(shutil.which("nmcli")),
        "threads": detector.inflight_count(),
        "inflight": detector.inflight_count(),
        "last_error": detector.last_error,
        "neighbor": nstat,
        "neighbor_count": db.query_one("SELECT COUNT(*) c FROM neighbors WHERE online=1")["c"],
    })


# ------------------------------------------------------------------ 总览
TREND_RANGES = {"1h": (3600, 60), "6h": (21600, 300), "24h": (86400, 900)}


@app.get("/api/overview")
def overview():
    now = time.time()
    today = time.mktime(time.localtime()[:3] + (0, 0, 0, 0, 0, -1))

    vlans = [vlan_stat(r) for r in db.query("SELECT * FROM vlans ORDER BY vid")]
    hosts_online = db.query_one("SELECT COUNT(*) c FROM hosts WHERE online=1")["c"]
    hosts_total = db.query_one("SELECT COUNT(*) c FROM hosts")["c"]
    conflicts_open = db.query_one(
        "SELECT COUNT(*) c FROM conflicts WHERE status IN ('open','acked')")["c"]
    alerts_today = db.query_one(
        "SELECT COUNT(*) c FROM events WHERE ts>=? AND level IN ('critical','warning')", (today,))["c"]
    watches = db.query_one("SELECT COUNT(*) c FROM watches WHERE enabled=1")["c"]

    # 趋势：按时间范围分桶，每分钟/5 分钟/15 分钟取该 VLAN 最大值，再跨 VLAN 求和
    range_key = request.args.get("range", "1h")
    span, step = TREND_RANGES.get(range_key, TREND_RANGES["1h"])
    rows = db.query(
        """SELECT CAST(ts/? AS INTEGER)*? AS bucket, vlan_id,
                  MAX(online) o, MAX(conflicts) c
           FROM metrics WHERE ts >= ? GROUP BY bucket, vlan_id ORDER BY bucket""",
        (step, step, now - span))
    agg = {}
    for r in rows:
        item = agg.setdefault(int(r["bucket"]), [0, 0])
        item[0] += int(r["o"] or 0)
        item[1] += int(r["c"] or 0)
    buckets = sorted(agg)
    trend = {"ts": buckets,
             "online": [agg[b][0] for b in buckets],
             "conflicts": [agg[b][1] for b in buckets]}

    events = db.query("SELECT * FROM events ORDER BY id DESC LIMIT 30")
    conflicts = db.query(
        """SELECT c.*, v.name AS vlan_name FROM conflicts c
           LEFT JOIN vlans v ON v.id=c.vlan_id
           WHERE c.status IN ('open','acked') ORDER BY c.last_seen DESC LIMIT 20""")
    sent = defender.stats()
    for c in conflicts:
        try:
            c["mac_list"] = json.loads(c["macs"])
        except Exception:
            c["mac_list"] = []
        c["kill_sent"] = sent.get(c["id"], 0)

    return ok({
        "totals": {
            "vlans": len(vlans),
            "vlans_enabled": sum(1 for v in vlans if v["enabled"]),
            "hosts_online": hosts_online,
            "hosts_total": hosts_total,
            "conflicts_open": conflicts_open,
            "alerts_today": alerts_today,
            "watches": watches,
        },
        "vlans": vlans,
        "trend": trend,
        "trend_range": range_key if range_key in TREND_RANGES else "1h",
        "events": events,
        "conflicts": conflicts,
        "server_time": int(now),
        "uptime": int(now - detector.started_at),
        "scan_count": detector.scan_count,
    })


# ------------------------------------------------------------------ VLAN
@app.get("/api/vlans")
def list_vlans():
    return ok([vlan_stat(r) for r in db.query("SELECT * FROM vlans ORDER BY vid")])


@app.get("/api/interfaces")
def list_interfaces():
    return ok(vlan_mod.physical_interfaces())


@app.post("/api/vlans")
def create_vlan():
    d = body()
    name = (d.get("name") or "").strip()
    parent = (d.get("parent") or "").strip()
    subnet = (d.get("subnet") or "").strip()
    probe_ip = (d.get("probe_ip") or "").strip()
    try:
        vid = int(d.get("vid"))
    except (TypeError, ValueError):
        return fail("VLAN ID 必须是 1-4094 的整数")
    try:
        interval = int(d.get("scan_interval") or 15)
    except (TypeError, ValueError):
        return fail("扫描间隔必须是整数秒")

    if not name:
        return fail("请填写名称")
    if not (1 <= vid <= 4094):
        return fail("VLAN ID 范围 1-4094")
    if not parent:
        return fail("请选择物理网卡")
    if not PARENT_RE.match(parent):
        return fail("物理网卡名含非法字符")
    if "." in parent:
        return fail("请选择物理网卡（不含 VLAN 子接口）")
    if not os.path.exists("/sys/class/net/%s" % parent):
        return fail("物理网卡 %s 不存在" % parent)
    try:
        vlan_mod.validate(subnet, probe_ip)
    except ValueError as e:
        return fail(str(e))
    if interval < 5 or interval > 86400:
        return fail("扫描间隔需在 5-86400 秒之间")

    iface = "%s.%d" % (parent, vid)
    if db.query_one("SELECT id FROM vlans WHERE iface=?", (iface,)):
        return fail("接口 %s 已被其他 VLAN 记录占用" % iface)

    try:
        iface, conname, managed = vlan_mod.create(vid, parent, subnet, probe_ip)
    except (RuntimeError, ValueError) as e:
        return fail("创建 VLAN 接口失败：%s" % e, 500)

    new_id = db.execute(
        """INSERT INTO vlans(name, vid, parent, iface, conname, subnet, probe_ip,
                             managed, enabled, scan_interval, created_at)
           VALUES(?,?,?,?,?,?,?,?,1,?,?)""",
        (name, vid, parent, iface, conname, subnet, probe_ip, managed, interval, time.time()))
    db.add_event("info", "vlan_add",
                 "新增 VLAN「%s」%s（%s，探测地址 %s）%s" %
                 (name, vid, iface, probe_ip, "" if managed else "（接管已有接口）"), vlan_id=new_id)
    # 立即触发一次扫描
    return ok(vlan_stat(db.query_one("SELECT * FROM vlans WHERE id=?", (new_id,))))


@app.patch("/api/vlans/<int:vid>")
def update_vlan(vid):
    row = db.query_one("SELECT * FROM vlans WHERE id=?", (vid,))
    if not row:
        return fail("VLAN 记录不存在", 404)
    d = body()
    fields, args = [], []
    if "name" in d and str(d["name"]).strip():
        fields.append("name=?")
        args.append(str(d["name"]).strip())
    if "enabled" in d:
        fields.append("enabled=?")
        args.append(1 if d["enabled"] else 0)
    if "scan_interval" in d:
        try:
            iv = int(d["scan_interval"])
        except (TypeError, ValueError):
            return fail("扫描间隔必须是整数")
        if iv < 5 or iv > 86400:
            return fail("扫描间隔需在 5-86400 秒之间")
        fields.append("scan_interval=?")
        args.append(iv)
    if not fields:
        return fail("没有可更新的字段")
    args.append(vid)
    db.execute("UPDATE vlans SET %s WHERE id=?" % ", ".join(fields), tuple(args))
    if "scan_interval" in d:
        db.execute("UPDATE vlans SET last_scan_at=NULL WHERE id=?", (vid,))
    return ok(vlan_stat(db.query_one("SELECT * FROM vlans WHERE id=?", (vid,))))


@app.delete("/api/vlans/<int:vid>")
def delete_vlan(vid):
    row = db.query_one("SELECT * FROM vlans WHERE id=?", (vid,))
    if not row:
        return fail("VLAN 记录不存在", 404)
    # 先停扫，避免删除过程中仍有任务写回
    db.execute("UPDATE vlans SET enabled=0 WHERE id=?", (vid,))
    ok_removed, detail = vlan_mod.remove(row["iface"], row["conname"], row["managed"])
    if not ok_removed:
        return fail("删除接口失败：%s" % detail, 500)
    with db.transaction() as conn:
        for table in ("hosts", "conflicts", "watches", "metrics", "neighbors"):
            conn.execute("DELETE FROM %s WHERE vlan_id=?" % table, (vid,))
        conn.execute("DELETE FROM vlans WHERE id=?", (vid,))
        conn.execute(
            "INSERT INTO events(ts,level,type,vlan_id,ip,message) VALUES(?,?,?,?,?,?)",
            (time.time(), "warning", "vlan_del", None, None,
             "删除 VLAN「%s」%s" % (row["name"], row["iface"])))
    return ok({"deleted": vid, "iface_kept": not row["managed"]})


@app.post("/api/vlans/<int:vid>/scan")
def trigger_scan(vid):
    row = db.query_one("SELECT * FROM vlans WHERE id=?", (vid,))
    if not row:
        return fail("VLAN 记录不存在", 404)
    # 只置空 last_scan_at：停用的 VLAN 会补扫一轮，但不改变 enabled 状态
    db.execute("UPDATE vlans SET last_scan_at=NULL WHERE id=?", (vid,))
    return ok({"queued": True, "enabled": bool(row["enabled"])})


# ------------------------------------------------------------------ 主机
@app.get("/api/hosts")
def list_hosts():
    vid = request.args.get("vlan_id", type=int)
    q = (request.args.get("q") or "").strip()
    # online 缺省或 =1 -> 仅在线；online=0 -> 仅离线；online=all -> 全部
    online = request.args.get("online")
    # source=device 只看被 CDP/LLDP 识别为网络设备的主机
    source = request.args.get("source")
    where = " WHERE 1=1"
    args = []
    if vid:
        where += " AND h.vlan_id=?"
        args.append(vid)
    if q:
        like = "%%%s%%" % escape_like(q)
        where += (" AND (h.ip LIKE ? ESCAPE '\\' OR h.mac LIKE ? ESCAPE '\\'"
                  " OR h.hostname LIKE ? ESCAPE '\\' OR h.vendor LIKE ? ESCAPE '\\')")
        args += [like] * 4
    if online == "0":
        where += " AND h.online=0"
    elif online != "all":
        where += " AND h.online=1"
    if source == "device":
        where += " AND h.mac IN (SELECT src_mac FROM neighbors WHERE src_mac IS NOT NULL)"

    total = db.query_one("SELECT COUNT(*) c FROM hosts h" + where, tuple(args))["c"]
    limit = min(max(request.args.get("limit", 200, type=int) or 200, 1), 500)
    offset = max(request.args.get("offset", 0, type=int) or 0, 0)
    sql = ("SELECT h.*, v.name AS vlan_name, v.vid AS vlan_vid FROM hosts h "
           "LEFT JOIN vlans v ON v.id=h.vlan_id" + where +
           " ORDER BY h.online DESC, h.last_seen DESC LIMIT ? OFFSET ?")
    rows = db.query(sql, tuple(args) + (limit, offset))
    _attach_devices(rows)
    return ok(rows, total=total, offset=offset, limit=limit)


def _attach_devices(rows):
    """按 MAC 关联 CDP/LLDP 识别结果，供前端展示设备身份（不改变主机语义）"""
    macs = sorted({r["mac"] for r in rows if r.get("mac")})
    if not macs:
        return
    marks = ",".join("?" * len(macs))
    found = db.query(
        "SELECT id, src_mac, protocol, system_name, os_type, platform, capability,"
        " port_id, port_desc, mgmt_ip, online, last_seen FROM neighbors"
        " WHERE src_mac IN (%s) ORDER BY last_seen DESC" % marks, tuple(macs))
    groups = {}
    for n in found:
        groups.setdefault(n["src_mac"], []).append(n)
    for r in rows:
        lst = groups.get(r["mac"])
        if not lst:
            continue
        top = lst[0]
        r["device"] = {
            "id": top["id"],
            "protocol": top["protocol"],
            "system_name": top["system_name"],
            "os_type": top["os_type"],
            "platform": top["platform"],
            "capability": top["capability"],
            "mgmt_ip": top["mgmt_ip"],
            "online": 1 if any(x["online"] for x in lst) else 0,
            "last_seen": top["last_seen"],
            "port_count": len(lst),
            "ports": [{"port_id": x["port_id"], "port_desc": x["port_desc"],
                       "protocol": x["protocol"]} for x in lst[:5]],
        }


@app.post("/api/hosts/<int:hid>/hostname")
def resolve_hostname(hid):
    """手动重新解析某个主机的主机名（用户点了"刷新"时调用）"""
    row = db.query_one("SELECT h.*, v.iface FROM hosts h LEFT JOIN vlans v ON v.id=h.vlan_id WHERE h.id=?",
                       (hid,))
    if not row:
        return fail("主机不存在", 404)
    name = hostname.lookup(row["ip"], row.get("iface"), force=True)
    if name:
        db.execute("UPDATE hosts SET hostname=? WHERE id=?", (name, hid))
    return ok({"id": hid, "ip": row["ip"], "hostname": name})


# ------------------------------------------------------------------ 冲突
@app.get("/api/conflicts")
def list_conflicts():
    status = request.args.get("status", "open")
    vid = request.args.get("vlan_id", type=int)
    q = (request.args.get("q") or "").strip()
    where = " WHERE 1=1"
    args = []
    if status == "open":
        where += " AND c.status IN ('open','acked')"
    elif status != "all":
        where += " AND c.status=?"
        args.append(status)
    if vid:
        where += " AND c.vlan_id=?"
        args.append(vid)
    if q:
        like = "%%%s%%" % escape_like(q)
        where += " AND (c.ip LIKE ? ESCAPE '\\' OR c.macs LIKE ? ESCAPE '\\')"
        args += [like, like]

    total = db.query_one("SELECT COUNT(*) c FROM conflicts c" + where, tuple(args))["c"]
    limit = min(max(request.args.get("limit", 100, type=int) or 100, 1), 500)
    offset = max(request.args.get("offset", 0, type=int) or 0, 0)
    sql = ("SELECT c.*, v.name AS vlan_name, v.vid AS vlan_vid FROM conflicts c "
           "LEFT JOIN vlans v ON v.id=c.vlan_id" + where +
           " ORDER BY c.last_seen DESC LIMIT ? OFFSET ?")
    rows = db.query(sql, tuple(args) + (limit, offset))
    sent = defender.stats()
    for r in rows:
        try:
            r["mac_list"] = json.loads(r["macs"])
        except Exception:
            r["mac_list"] = []
        r["kill_sent"] = sent.get(r["id"], 0)
    return ok(rows, total=total, offset=offset, limit=limit)


@app.post("/api/conflicts/<int:cid>/<string:action>")
def conflict_action(cid, action):
    row = db.query_one("SELECT * FROM conflicts WHERE id=?", (cid,))
    if not row:
        return fail("冲突记录不存在", 404)
    if action == "ack":
        db.execute("UPDATE conflicts SET status='acked', acked_at=? WHERE id=?", (time.time(), cid))
        db.add_event("info", "conflict_ack", "冲突 %s 已确认" % row["ip"], vlan_id=row["vlan_id"], ip=row["ip"])
    elif action == "resolve":
        db.execute("UPDATE conflicts SET status='resolved', kill_enabled=0 WHERE id=?", (cid,))
        if row["kill_enabled"]:
            db.add_event("info", "defend_stop", "冲突 %s 已解决，停止发送 ARP 下线报文" % row["ip"],
                         vlan_id=row["vlan_id"], ip=row["ip"])
        db.add_event("info", "conflict_resolved", "冲突 %s 已手动标记解决" % row["ip"],
                     vlan_id=row["vlan_id"], ip=row["ip"])
    elif action == "kill":
        return _start_kill(row)
    elif action == "unkill":
        db.execute("UPDATE conflicts SET kill_enabled=0 WHERE id=?", (cid,))
        db.add_event("warning", "defend_stop", "已停止向 %s 发送 ARP 下线报文" % row["ip"],
                     vlan_id=row["vlan_id"], ip=row["ip"])
    else:
        return fail("未知操作")
    return ok({"id": cid, "action": action})


def _start_kill(row):
    """对冲突 IP 中指定的一台主机持续发送 ARP 下线报文"""
    cid = row["id"]
    if row["status"] not in ("open", "acked"):
        return fail("冲突已解除，无需处置")
    vlan = db.query_one("SELECT * FROM vlans WHERE id=?", (row["vlan_id"],))
    if not vlan:
        return fail("VLAN 不存在", 404)
    try:
        mac_list = json.loads(row["macs"] or "[]")
    except Exception:
        mac_list = []
    target = (body().get("mac") or "").strip().lower()
    if not target:
        return fail("请选择要处置的主机 MAC")
    if target not in [m.lower() for m in mac_list]:
        return fail("MAC %s 不在该冲突的主机列表中" % target)
    if vlan_mod.iface_state(vlan["iface"]) not in ("up", "unknown"):
        return fail("接口 %s 未就绪，无法发送报文" % vlan["iface"])

    with db.transaction() as conn:
        cur = conn.execute(
            """UPDATE conflicts SET kill_mac=?, kill_enabled=1, kill_started=?
               WHERE id=? AND status IN ('open','acked')""",
            (target, time.time(), cid))
        if cur.rowcount == 0:
            return fail("冲突状态已变化，请刷新后重试", 409)
        conn.execute(
            "INSERT INTO events(ts,level,type,vlan_id,ip,message) VALUES(?,?,?,?,?,?)",
            (time.time(), "warning", "defend_start", row["vlan_id"], row["ip"],
             "开始向 %s（MAC %s）持续发送 ARP 下线报文（VLAN「%s」），直至冲突解除或手动停止"
             % (row["ip"], target, vlan["name"])))
    out = db.query_one("SELECT * FROM conflicts WHERE id=?", (cid,))
    out["mac_list"] = mac_list
    return ok(out)


# ------------------------------------------------------------------ 关注 IP
@app.get("/api/watches")
def list_watches():
    rows = db.query("""SELECT w.*, v.name AS vlan_name,
                              (SELECT COUNT(*) FROM conflicts c
                                WHERE c.vlan_id=w.vlan_id AND c.ip=w.ip AND c.status IN ('open','acked')) AS active
                       FROM watches w LEFT JOIN vlans v ON v.id=w.vlan_id ORDER BY w.id DESC""")
    return ok(rows)


@app.post("/api/watches")
def create_watch():
    d = body()
    ip = (d.get("ip") or "").strip()
    try:
        vlan_id = int(d.get("vlan_id"))
    except (TypeError, ValueError):
        return fail("请选择 VLAN")
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return fail("IP 格式不正确")
    vlan = db.query_one("SELECT * FROM vlans WHERE id=?", (vlan_id,))
    if not vlan:
        return fail("VLAN 不存在", 404)
    try:
        if ipaddress.ip_address(ip) not in ipaddress.ip_network(vlan["subnet"], strict=False):
            return fail("IP 不属于该 VLAN 子网 %s" % vlan["subnet"])
    except ValueError:
        return fail("子网配置异常")
    try:
        db.execute("INSERT INTO watches(vlan_id, ip, enabled, created_at) VALUES(?,?,1,?)",
                   (vlan_id, ip, time.time()))
    except Exception:
        return fail("该 IP 已在关注列表中")
    db.add_event("info", "watch_add", "开始持续监测 %s（VLAN「%s」）" % (ip, vlan["name"]),
                 vlan_id=vlan_id, ip=ip)
    return ok({"ip": ip, "vlan_id": vlan_id})


@app.delete("/api/watches/<int:wid>")
def delete_watch(wid):
    row = db.query_one("SELECT * FROM watches WHERE id=?", (wid,))
    if not row:
        return fail("记录不存在", 404)
    db.execute("DELETE FROM watches WHERE id=?", (wid,))
    db.add_event("info", "watch_del", "停止监测 %s" % row["ip"], vlan_id=row["vlan_id"], ip=row["ip"])
    return ok({"deleted": wid})


# ------------------------------------------------------------------ 网络设备（CDP/LLDP）
@app.get("/api/neighbors")
def list_neighbors():
    vid = request.args.get("vlan_id", type=int)
    q = (request.args.get("q") or "").strip()
    online = request.args.get("online", "1")
    sql = """SELECT n.*, v.name AS vlan_name, v.vid AS vlan_vid
             FROM neighbors n LEFT JOIN vlans v ON v.id=n.vlan_id WHERE 1=1"""
    args = []
    if vid:
        sql += " AND n.vlan_id=?"
        args.append(vid)
    if q:
        like = "%%%s%%" % escape_like(q)
        sql += """ AND (n.system_name LIKE ? ESCAPE '\\' OR n.mgmt_ip LIKE ? ESCAPE '\\'
                     OR n.iface LIKE ? ESCAPE '\\' OR n.port_id LIKE ? ESCAPE '\\'
                     OR n.platform LIKE ? ESCAPE '\\' OR n.src_mac LIKE ? ESCAPE '\\'
                     OR n.os_type LIKE ? ESCAPE '\\')"""
        args += [like] * 7
    if online == "1":
        sql += " AND n.online=1"
    elif online == "0":
        sql += " AND n.online=0"
    sql += " ORDER BY n.online DESC, n.last_seen DESC LIMIT 300"
    return ok(db.query(sql, tuple(args)))


@app.post("/api/neighbors/scan")
def scan_neighbors():
    """立即触发一次 CDP/LLDP 采集（异步执行，避免请求阻塞）"""
    import threading

    vid = (body() or {}).get("vlan_id")
    targets = []
    if vid:
        try:
            vid = int(vid)
        except (TypeError, ValueError):
            return fail("vlan_id 必须是整数")
        row = db.query_one("SELECT iface, id FROM vlans WHERE id=?", (vid,))
        if not row:
            return fail("VLAN 记录不存在", 404)
        targets.append((row["iface"], row["id"]))
    else:
        targets = neighbor._interfaces()
    if not targets:
        return fail("没有已启用的 VLAN，无法采集")

    def _run():
        for iface, vlan_id in targets:
            try:
                neighbor.scan_one(iface, vlan_id, seconds=(70 if vlan_id is None else 10))
            except Exception as e:
                db.add_event("warning", "neighbor_error",
                             "接口 %s 采集 CDP/LLDP 失败：%s" % (iface, e), vlan_id=vlan_id)

    threading.Thread(target=_run, name="neighbor-now", daemon=True).start()
    return ok({"queued": True, "interfaces": [t[0] for t in targets]})


@app.get("/api/neighbors/summary")
def neighbor_summary():
    """按设备归并，用于卡片式展示"""
    vid = request.args.get("vlan_id", type=int)
    q = (request.args.get("q") or "").strip()
    online = request.args.get("online", "1")
    sql = """SELECT n.*, v.name AS vlan_name, v.vid AS vlan_vid
             FROM neighbors n LEFT JOIN vlans v ON v.id=n.vlan_id WHERE 1=1"""
    args = []
    if vid:
        sql += " AND n.vlan_id=?"
        args.append(vid)
    if q:
        like = "%%%s%%" % escape_like(q)
        sql += """ AND (n.system_name LIKE ? ESCAPE '\\' OR n.mgmt_ip LIKE ? ESCAPE '\\'
                     OR n.iface LIKE ? ESCAPE '\\' OR n.port_id LIKE ? ESCAPE '\\'
                     OR n.platform LIKE ? ESCAPE '\\' OR n.src_mac LIKE ? ESCAPE '\\'
                     OR n.os_type LIKE ? ESCAPE '\\')"""
        args += [like] * 7
    if online == "1":
        sql += " AND n.online=1"
    elif online == "0":
        sql += " AND n.online=0"
    sql += " ORDER BY n.online DESC, n.last_seen DESC LIMIT 500"
    rows = db.query(sql, tuple(args))
    devices = {}
    for r in rows:
        key = (r["system_name"] or "") + "|" + (r["mgmt_ip"] or "") + "|" + (r["src_mac"] or "")
        dev = devices.get(key)
        if not dev:
            dev = dict(r)
            dev["ports"] = []
            devices[key] = dev
        # 同一设备的多条通告可能只有部分带系统类型/型号，取到即补全
        for f in ("os_type", "platform", "capability", "system_desc"):
            if not dev.get(f) and r[f]:
                dev[f] = r[f]
        dev["ports"].append({
            "iface": r["iface"], "port_id": r["port_id"], "port_desc": r["port_desc"],
            "vlan_id": r["vlan_id"], "vlan_vid": r["vlan_vid"], "vlan_name": r["vlan_name"],
            "protocol": r["protocol"], "online": r["online"],
            "native_vlan": r["native_vlan"], "last_seen": r["last_seen"],
            "os_type": r["os_type"], "platform": r["platform"],
            "capability": r["capability"],
        })
        dev["online"] = 1 if (dev["online"] or r["online"]) else 0
    return ok(list(devices.values()))


# ------------------------------------------------------------------ 事件
@app.get("/api/events")
def list_events():
    level = request.args.get("level", "all")
    q = (request.args.get("q") or "").strip()
    where = " WHERE 1=1"
    args = []
    if level in ("critical", "warning", "info"):
        where += " AND level=?"
        args.append(level)
    if q:
        where += " AND message LIKE ? ESCAPE '\\'"
        args.append("%%%s%%" % escape_like(q))
    total = db.query_one("SELECT COUNT(*) c FROM events" + where, tuple(args))["c"]
    limit = request.args.get("limit", 50, type=int)
    if not limit or limit < 0:
        limit = 50
    limit = min(limit, 200)
    offset = max(request.args.get("offset", 0, type=int) or 0, 0)
    rows = db.query("SELECT * FROM events" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                    tuple(args) + (limit, offset))
    return ok(rows, total=total, offset=offset, limit=limit)


# ------------------------------------------------------------------ 设置
def _int_setting(key, default):
    try:
        return int(db.get_setting(key, default))
    except (TypeError, ValueError):
        return default


@app.get("/api/settings")
def get_settings():
    return ok({
        "scan_default_interval": _int_setting("scan_default_interval", 15),
        "sound": db.get_setting("sound", "1") == "1",
        "neighbor_interval": _int_setting("neighbor_interval", 120),
    })


def _truthy(value):
    if isinstance(value, str):
        return value.strip().lower() not in ("", "0", "false", "no", "off")
    return bool(value)


@app.put("/api/settings")
def put_settings():
    d = body()
    if "scan_default_interval" in d:
        try:
            iv = max(5, int(d["scan_default_interval"]))
        except (TypeError, ValueError):
            return fail("间隔必须是整数")
        db.set_setting("scan_default_interval", iv)
    if "sound" in d:
        db.set_setting("sound", "1" if _truthy(d["sound"]) else "0")
    if "neighbor_interval" in d:
        try:
            iv = max(30, int(d["neighbor_interval"]))
        except (TypeError, ValueError):
            return fail("邻居采集间隔必须是整数")
        db.set_setting("neighbor_interval", iv)
    return ok({"saved": True})


if __name__ == "__main__":
    create_app()

    def _sigterm(*_):
        stop_workers()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _sigterm)
    app.run(host="0.0.0.0", port=5000, threaded=True, debug=False)
