"""检测引擎：按 VLAN 周期扫描，维护主机在线状态、冲突记录、指标与告警事件"""
import concurrent.futures as futures
import json
import threading
import time
import traceback

from . import db, hostname, log, scanner

ONLINE_GRACE = 90          # 连续多久没扫到视为离线（秒）
MAX_EVENT_PER_MIN = 60     # 同类事件每分钟上限（洪泛保护）
RESOLVE_CONFIRM = 2        # 连续多少轮只剩唯一 MAC 才判定冲突解除
WATCHDOG_TIMEOUT = 180     # 单轮扫描超过该时长则允许重新提交


class Detector(object):
    def __init__(self):
        self._stop = threading.Event()
        self._thread = None
        self._pool = None
        self._name_pool = None
        self._inflight = {}       # vlan_id -> (token, started_ts)
        self._token = 0
        self._lock = threading.Lock()
        self._resolved_streak = {}  # (vlan_id, ip) -> 连续单 MAC 轮数
        self._name_inflight = set()
        self._event_window = {}   # 事件类型 -> [窗口起点, 计数]
        self.started_at = time.time()
        self.scan_count = 0
        self.last_error = None
        self.log = log.get("detector")

    # ---------------- 生命周期 ----------------
    def start(self):
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            if self._pool is None:
                self._pool = futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="scan")
            if self._name_pool is None:
                self._name_pool = futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="hostname")
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="detector", daemon=True)
            self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        for pool in (self._pool, self._name_pool):
            if pool is not None:
                pool.shutdown(wait=False, cancel_futures=True)
        self._pool = None
        self._name_pool = None
        with self._lock:
            self._inflight.clear()
            self._name_inflight.clear()
            self._resolved_streak.clear()

    def is_scanning(self, vid):
        with self._lock:
            return vid in self._inflight

    def inflight_count(self):
        with self._lock:
            return len(self._inflight)

    # ---------------- 调度 ----------------
    def _loop(self):
        last_prune = 0
        while not self._stop.is_set():
            try:
                # 停用的 VLAN 在 last_scan_at 被置空后仍会补扫一轮（手动"立即扫描"）
                vlans = db.query("SELECT * FROM vlans WHERE enabled=1 OR last_scan_at IS NULL")
                now = time.time()

                # 看门狗：超时任务只摘掉自己那一份令牌，避免误伤已重新提交的任务
                stale = []
                with self._lock:
                    for key, (tok, ts0) in list(self._inflight.items()):
                        if now - ts0 > WATCHDOG_TIMEOUT:
                            self._inflight.pop(key, None)
                            stale.append(key)
                for key in stale:
                    self.last_error = "vlan %s 扫描超时被强制释放" % key
                    self.log.warning("VLAN %s 扫描超过 %ss，已允许重新提交", key, WATCHDOG_TIMEOUT)

                for v in vlans:
                    interval = v.get("scan_interval") or 15
                    last = v.get("last_scan_at") or 0
                    if now - last < interval:
                        continue
                    with self._lock:
                        if v["id"] in self._inflight:
                            continue
                        self._token += 1
                        token = self._token
                        self._inflight[v["id"]] = (token, now)
                    try:
                        if self._pool is None:
                            raise RuntimeError("扫描线程池未启动")
                        self._pool.submit(self._scan_vlan, v, token)
                    except Exception:
                        with self._lock:
                            cur = self._inflight.get(v["id"])
                            if cur and cur[0] == token:
                                self._inflight.pop(v["id"], None)
                        self.last_error = traceback.format_exc(limit=2)
                        self.log.exception("提交 VLAN %s 扫描任务失败", v["id"])

                if now - last_prune > 600:
                    db.prune()
                    last_prune = now
            except Exception:
                self.last_error = traceback.format_exc(limit=2)
                self.log.exception("调度循环异常")
            self._stop.wait(2)

    # ---------------- 单次扫描 ----------------
    def _scan_vlan(self, vlan, token):
        vid = vlan["id"]
        started = time.time()
        try:
            results, err = scanner.scan(vlan["iface"], vlan["subnet"])
            if err:
                self._mark_error(vid, err, vlan)
            else:
                self._mark_error(vid, None, vlan)
                self._apply(vlan, results)
                self._schedule_hostnames(vlan, results)
                with self._lock:
                    self.scan_count += 1
        except Exception:
            self.last_error = traceback.format_exc(limit=2)
            self.log.exception("VLAN %s 扫描失败", vid)
            self._mark_error(vid, self.last_error, vlan)
        finally:
            try:
                db.execute("UPDATE vlans SET last_scan_at=? WHERE id=?", (started, vid))
            except Exception:
                self.last_error = traceback.format_exc(limit=2)
                self.log.exception("更新 VLAN %s last_scan_at 失败", vid)
            finally:
                with self._lock:
                    cur = self._inflight.get(vid)
                    if cur and cur[0] == token:
                        self._inflight.pop(vid, None)

    def _mark_error(self, vid, err, vlan):
        if err:
            prev = vlan.get("last_error")
            db.execute("UPDATE vlans SET last_error=? WHERE id=?", (err[:500], vid))
            if prev != err[:500] and self._allow_event("scan_error"):
                db.add_event("warning", "scan_error", "VLAN「%s」扫描异常：%s" % (vlan["name"], err[:160]),
                             vlan_id=vid)
        else:
            if vlan.get("last_error"):
                db.execute("UPDATE vlans SET last_error=NULL WHERE id=?", (vid,))

    # ---------------- 结果处理 ----------------
    def _allow_event(self, type_):
        """同类事件每分钟最多 MAX_EVENT_PER_MIN 条，防止抖动刷屏。"""
        now = time.time()
        with self._lock:
            win = self._event_window.get(type_)
            if not win or now - win[0] >= 60:
                self._event_window[type_] = [now, 1]
                return True
            if win[1] >= MAX_EVENT_PER_MIN:
                return False
            win[1] += 1
            return True

    @staticmethod
    def _event(conn, level, type_, message, vlan_id=None, ip=None):
        conn.execute(
            "INSERT INTO events(ts,level,type,vlan_id,ip,message) VALUES(?,?,?,?,?,?)",
            (time.time(), level, type_, vlan_id, ip, message))

    def _apply(self, vlan, results):
        vid = vlan["id"]
        now = time.time()
        interval = vlan.get("scan_interval") or 15
        grace = max(ONLINE_GRACE, interval * 4)

        ip_macs = {}
        for r in results:
            ip_macs.setdefault(r["ip"], {})[r["mac"]] = r.get("vendor") or "Unknown"
        conflict_ips = {ip: sorted(macs) for ip, macs in ip_macs.items() if len(macs) > 1}

        # 整轮写入共用一条连接/一个事务，异常整体回滚
        with db.transaction() as conn:
            # 1. 主机表：一次 executemany，避免每台主机一个事务
            conn.executemany(
                """INSERT INTO hosts(vlan_id, ip, mac, vendor, online, first_seen, last_seen, seen_count)
                   VALUES(?,?,?,?,1,?,?,1)
                   ON CONFLICT(vlan_id, ip, mac) DO UPDATE SET
                     online=1, last_seen=excluded.last_seen, seen_count=seen_count+1,
                     vendor=CASE WHEN excluded.vendor!='Unknown' THEN excluded.vendor ELSE vendor END""",
                [(vid, r["ip"], r["mac"], r["vendor"], now, now) for r in results])
            conn.execute("UPDATE hosts SET online=0 WHERE vlan_id=? AND last_seen < ?",
                         (vid, now - grace))

            # 2. 冲突 UPSERT：部分唯一索引保证每个 IP 至多一条 open/acked
            open_map = {
                r["ip"]: r for r in conn.execute(
                    "SELECT id, ip, macs FROM conflicts WHERE vlan_id=? AND status IN ('open','acked')",
                    (vid,))
            }
            for ip, macs in conflict_ips.items():
                key = json.dumps(macs)
                old = open_map.get(ip)
                row = conn.execute(
                    """INSERT INTO conflicts(vlan_id, ip, macs, status, severity, hits, first_seen, last_seen)
                       VALUES(?,?,?,'open','critical',1,?,?)
                       ON CONFLICT(vlan_id, ip) WHERE status IN ('open','acked')
                       DO UPDATE SET macs=excluded.macs, hits=conflicts.hits+1, last_seen=excluded.last_seen
                       RETURNING id, hits""", (vid, ip, key, now, now)).fetchone()
                if row["hits"] == 1:
                    if self._allow_event("conflict_new"):
                        self._event(
                            conn, "critical", "conflict_new",
                            "检测到 IP 冲突：%s 被 %d 个 MAC 占用 [%s]（VLAN「%s」）"
                            % (ip, len(macs), ", ".join(macs), vlan["name"]), vid, ip)
                elif old is None or old["macs"] != key:
                    if self._allow_event("conflict_change"):
                        self._event(
                            conn, "warning", "conflict_change",
                            "冲突地址 %s 的 MAC 集合发生变化：[%s]" % (ip, ", ".join(macs)), vid, ip)

            # 3. 解除：仅当该 IP 本轮被扫到且连续 N 轮只剩唯一 MAC
            #    （本轮完全没扫到 = 可能离线，保持 open，避免"解除-重建"抖动）
            for ip, row in open_map.items():
                if ip in conflict_ips:
                    with self._lock:
                        self._resolved_streak.pop((vid, ip), None)
                    continue
                if ip not in ip_macs:
                    continue
                with self._lock:
                    streak = self._resolved_streak.get((vid, ip), 0) + 1
                    self._resolved_streak[(vid, ip)] = streak
                if streak < RESOLVE_CONFIRM:
                    continue
                with self._lock:
                    self._resolved_streak.pop((vid, ip), None)
                conn.execute(
                    """UPDATE conflicts SET status='resolved', last_seen=?,
                       kill_enabled=0, kill_mac=NULL WHERE id=?""", (now, row["id"]))
                if self._allow_event("conflict_resolved"):
                    self._event(conn, "info", "conflict_resolved",
                                "IP 冲突已解除：%s（VLAN「%s」）" % (ip, vlan["name"]), vid, ip)

            with self._lock:
                for key in [k for k in self._resolved_streak if k[0] == vid and k[1] not in open_map]:
                    self._resolved_streak.pop(key, None)

            # 4. 关注 IP：一次取回，去掉逐条查询
            watch_ips = {r["ip"] for r in conn.execute(
                "SELECT ip FROM watches WHERE vlan_id=? AND enabled=1", (vid,))}
            for ip in sorted(watch_ips & set(conflict_ips)):
                exists = conn.execute(
                    """SELECT 1 FROM events WHERE type='watch_hit' AND vlan_id=? AND ip=?
                       AND ts > ? LIMIT 1""", (vid, ip, now - 300)).fetchone()
                if not exists:
                    self._event(conn, "critical", "watch_hit",
                                "重点关注 IP %s 发生冲突！" % ip, vid, ip)

            # 5. 指标快照
            online = conn.execute(
                "SELECT COUNT(*) c FROM hosts WHERE vlan_id=? AND online=1", (vid,)).fetchone()["c"]
            conn.execute("INSERT INTO metrics(ts,vlan_id,online,conflicts) VALUES(?,?,?,?)",
                         (time.time(), vid, online, len(conflict_ips)))

    # ---------------- 主机名解析 ----------------
    def _schedule_hostnames(self, vlan, results):
        """扫描完成后异步补全主机名，不阻塞扫描周期

        只解析"已知主机名仍为空"的 IP，避免每轮重复发包；同一 VLAN 同时只跑一路。
        """
        vid = vlan["id"]
        with self._lock:
            if vid in self._name_inflight:
                return
            self._name_inflight.add(vid)

        try:
            known = {
                r["ip"] for r in db.query(
                    "SELECT DISTINCT ip FROM hosts WHERE vlan_id=? AND hostname IS NOT NULL AND hostname!=''",
                    (vid,))
            }
            pending = []
            seen = set()
            for r in results:
                ip = r["ip"]
                if ip in known or ip in seen:
                    continue
                seen.add(ip)
                pending.append(ip)
            pending = pending[:hostname.MAX_PER_ROUND]
            pool = self._name_pool
            if not pending or pool is None:
                with self._lock:
                    self._name_inflight.discard(vid)
                return

            pool.submit(self._resolve_hostnames, vid, vlan["iface"], pending)
        except RuntimeError:
            # 解释器/线程池已关闭（进程退出中）
            with self._lock:
                self._name_inflight.discard(vid)
        except Exception:
            with self._lock:
                self._name_inflight.discard(vid)
            self.last_error = traceback.format_exc(limit=2)
            self.log.exception("VLAN %s 提交主机名解析失败", vid)

    def _resolve_hostnames(self, vid, iface, ips):
        try:
            mapping = hostname.resolve_many(ips, iface)
            for ip, name in mapping.items():
                db.execute(
                    "UPDATE hosts SET hostname=? WHERE vlan_id=? AND ip=? AND (hostname IS NULL OR hostname='')",
                    (name, vid, ip))
        except Exception:
            self.last_error = traceback.format_exc(limit=2)
            self.log.exception("VLAN %s 主机名解析失败", vid)
        finally:
            with self._lock:
                self._name_inflight.discard(vid)
