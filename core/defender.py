"""冲突处置：对冲突 IP 中指定的一台主机持续发送 ARP 下线报文

原理：向目标主机（按 MAC 定位）周期发送 ARP 应答（op=2），
      把「冲突 IP」映射到本 VLAN 探测网卡的 MAC，
      目标主机刷新 ARP 缓存后被引导走错误下一跳，从而"掉线"。

出于安全考虑：
  - 只有显式开启「隔离」的冲突才会发送，冲突解除或关闭隔离立即停止；
  - 报文只发往被选中的那一台主机（单播以太帧），不广播、不影响同网段其他设备；
  - 全部动作记入事件日志。
"""
import json
import socket
import struct
import threading
import time
import traceback

from . import db, log

ETH_P_ARP = 0x0806
ARP_REPLY = 2
SEND_INTERVAL = 1.0     # 发送周期（秒）
BURST = 3               # 每个周期连发次数，提高命中率
FAIL_LIMIT = 3          # 连续失败多少次后自动停止隔离


def _frame(dst_mac, src_mac, src_ip, dst_ip):
    eth = struct.pack("!6s6sH",
                      bytes.fromhex(dst_mac.replace(":", "")),
                      bytes.fromhex(src_mac.replace(":", "")),
                      ETH_P_ARP)
    arp = struct.pack("!HHBBH6s4s6s4s",
                      1, 0x0800, 6, 4, ARP_REPLY,
                      bytes.fromhex(src_mac.replace(":", "")),
                      socket.inet_aton(src_ip),
                      bytes.fromhex(dst_mac.replace(":", "")),
                      socket.inet_aton(dst_ip))
    frame = eth + arp
    return frame + b"\x00" * max(0, 60 - len(frame))   # 补足以太网最小帧长


class Defender(object):
    def __init__(self):
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()
        self.sent = {}          # conflict_id -> 累计发送帧数
        self.last_error = None
        self.log = log.get("defender")
        self._socks = {}        # iface -> 复用的 AF_PACKET 套接字
        self._macs = {}         # iface -> 接口 MAC
        self._failures = {}     # conflict_id -> 连续失败次数

    # ---------------- 生命周期 ----------------
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="defender", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        self._close_socks()

    # ---------------- 调度 ----------------
    def _loop(self):
        while not self._stop.is_set():
            try:
                self._once()
            except Exception:
                self.last_error = traceback.format_exc(limit=2)
                self.log.exception("隔离调度异常")
            self._stop.wait(SEND_INTERVAL)

    def _once(self):
        rows = db.query(
            """SELECT c.id, c.ip, c.vlan_id, c.status, c.kill_mac, c.macs, v.iface
               FROM conflicts c LEFT JOIN vlans v ON v.id=c.vlan_id
               WHERE c.kill_mac IS NOT NULL AND c.kill_enabled=1""")
        active = set()
        for r in rows:
            active.add(r["id"])
            if r["status"] not in ("open", "acked") or not r["iface"]:
                # 冲突已解除 / VLAN 被删：自动停止隔离
                self._stop_one(r, "冲突 %s 已结束，停止发送 ARP 下线报文" % r["ip"])
                continue
            try:
                macs = {m.lower() for m in json.loads(r["macs"] or "[]")}
            except (TypeError, ValueError):
                macs = set()
            if (r["kill_mac"] or "").lower() not in macs:
                self._stop_one(r, "目标 MAC %s 已不在冲突 %s 中，停止发送" % (r["kill_mac"], r["ip"]))
                continue
            try:
                n = self._send(r["iface"], r["ip"], r["kill_mac"])
                self._failures.pop(r["id"], None)
                with self._lock:
                    self.sent[r["id"]] = self.sent.get(r["id"], 0) + n
            except Exception as e:
                self.last_error = "隔离 %s 发送失败: %s" % (r["ip"], e)
                self.log.warning("隔离 %s 发送失败: %s", r["ip"], e)
                count = self._failures.get(r["id"], 0) + 1
                self._failures[r["id"]] = count
                if count >= FAIL_LIMIT:
                    self._stop_one(r, "接口 %s 连续 %d 次发送失败，停止隔离 %s"
                                   % (r["iface"], count, r["ip"]))
        with self._lock:
            for key in list(self.sent):
                if key not in active:
                    self.sent.pop(key, None)
        for key in list(self._failures):
            if key not in active:
                self._failures.pop(key, None)

    def _stop_one(self, row, message):
        db.execute("UPDATE conflicts SET kill_enabled=0 WHERE id=?", (row["id"],))
        db.add_event("info", "defend_stop", message, vlan_id=row["vlan_id"], ip=row["ip"])

    # ---------------- 发送 ----------------
    def _mac(self, iface):
        mac = self._macs.get(iface)
        if mac is None:
            with open("/sys/class/net/%s/address" % iface) as f:
                mac = f.read().strip().lower()
            self._macs[iface] = mac
        return mac

    def _sock(self, iface):
        sock = self._socks.get(iface)
        if sock is None:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
            sock.bind((iface, 0))
            self._socks[iface] = sock
        return sock

    def _drop(self, iface):
        sock = self._socks.pop(iface, None)
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        self._macs.pop(iface, None)

    def _close_socks(self):
        for iface in list(self._socks):
            self._drop(iface)

    def _send(self, iface, target_ip, target_mac):
        """向 target_mac 发送 ARP 回复：target_ip -> 本接口 MAC"""
        with open("/sys/class/net/%s/operstate" % iface) as f:
            if f.read().strip() not in ("up", "unknown"):
                raise RuntimeError("接口 %s 未就绪" % iface)
        src_mac = self._mac(iface)

        frame = _frame(target_mac, src_mac, target_ip, target_ip)
        sock = self._sock(iface)
        try:
            for _ in range(BURST):
                sock.send(frame)
                time.sleep(0.05)
        except OSError:
            self._drop(iface)
            raise
        return BURST

    # ---------------- 对外：统计 ----------------
    def stats(self):
        with self._lock:
            return dict(self.sent)
