"""邻居设备发现：被动监听 CDP / LLDP 报文，解析交换机等网络设备的基础信息

工作方式：
  - 在各 VLAN 子接口（或指定物理网卡）上使用 AF_PACKET 原始套接字收包；
  - 只解析目标 MAC 为 01:80:c2:00:00:0e（LLDP）/ 01:00:0c:cc:cc:cc（CDP）的报文；
  - 按 (dev, 设备名, 管理地址, 远端端口) 归并为一条邻居记录写入 neighbors 表；
  - 不做主动发送，对现网完全无影响。

注意：LLDP/CDP 均为二层协议，只能看到**直连**的交换机端口信息，跨跳设备不可见。
"""
import re
import socket
import struct
import threading
import time
import traceback

from . import db, log

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1
ETH_P_8021Q = 0x8100
ETH_P_8021AD = 0x88A8

LLDP_MULTICAST = "01:80:c2:00:00:0e"
CDP_MULTICAST = "01:00:0c:cc:cc:cc"

OFFLINE_GRACE = 300        # 多久没再收到报文视为邻居下线（秒）

# LLDP TLV 类型
TLV_END, TLV_CHASSIS, TLV_PORT, TLV_TTL = 0, 1, 2, 3
TLV_PORT_DESC, TLV_SYSTEM_NAME, TLV_SYSTEM_DESC = 4, 5, 6
TLV_SYSTEM_CAP = 7
TLV_MGMT_ADDR = 8
TLV_ORG_SPECIFIC = 127        # 厂商自定义 TLV，型号常藏在这里

CAP_NAMES = {
    0x0001: "其它", 0x0002: "中继器", 0x0004: "网桥",
    0x0008: "WLAN 接入点", 0x0010: "路由器", 0x0020: "电话",
    0x0040: "DOCSIS 设备", 0x0080: "终端站点", 0x0100: "其它",
}

# 系统类型：CDP 无专用 TLV，只能从 Version 字段的软件平台描述推断；
# LLDP 优先用 System Capabilities，其次再看 System Description
OS_RULES = (
    ("comware", "Comware"),
    ("vrp", "VRP"),
    ("ruijie", "RGOS"),
    ("ios xr", "IOS XR"),
    ("ios xe", "IOS XE"),
    ("ios", "IOS"),
    ("nx-os", "NX-OS"),
    ("junos", "JunOS"),
    ("arubaos", "ArubaOS"),
    ("fortios", "FortiOS"),
    ("pansos", "PAN-OS"),
    ("linux", "Linux"),
    ("windows", "Windows"),
)

# 厂商 OUI（3 字节）及其型号子类型，命中即可直接取出型号
# 华三 / 华为 / 锐捷 / 思科 / Aruba
ORG_OUIS = {
    b"\x00\x0b\xb6": (None, "h3c"),      # H3C
    b"\x00\x0b\xbb": (None, "h3c"),
    b"\x00\x22\xa1": (None, "h3c"),
    b"\x00\x25\x9e": (None, "h3c"),
    b"\x00\xe0\xfc": (5, "huawei"),      # Huawei 型号子类型
    b"\x00\x18\x82": (5, "huawei"),
    b"\x00\x1a\xa1": (None, "ruijie"),   # Ruijie
    b"\x00\x74\x9c": (None, "ruijie"),
    b"\x00\x00\x0c": (None, "cisco"),    # Cisco
}


def _mac_str(raw):
    return ":".join("%02x" % b for b in raw)


def _decode(b):
    return b.decode("utf-8", "replace").strip("\x00 \r\n")


def _strip_vlan(frame):
    """剥离 802.1Q/ad 标签，返回 (ether_type, payload_offset)"""
    if len(frame) < 14:
        return None, None
    etype = struct.unpack("!H", frame[12:14])[0]
    off = 14
    while etype in (ETH_P_8021Q, ETH_P_8021AD) and len(frame) >= off + 4:
        etype = struct.unpack("!H", frame[off + 2:off + 4])[0]
        off += 4
    # 802.3 LLC/SNAP：CDP 用这种封装，12-14 字节是长度而不是以太类型
    if etype <= 1500:
        if (len(frame) < off + 8 or frame[off] != 0xAA
                or frame[off + 1] != 0xAA or frame[off + 2] != 0x03):
            return None, None
        etype = struct.unpack("!H", frame[off + 6:off + 8])[0]
        off += 8
    return etype, off


# ------------------------------------------------------------------ LLDP
def parse_lldp(payload):
    """解析 LLDP PDU，返回设备信息字典"""
    out = {}
    off = 0
    caps = 0
    while off + 2 <= len(payload):
        header = struct.unpack("!H", payload[off:off + 2])[0]
        tlv_type = header >> 9
        length = header & 0x1FF
        off += 2
        val = payload[off:off + length]
        off += length
        if tlv_type == TLV_END:
            break
        if len(val) < length:
            break
        if tlv_type == TLV_CHASSIS and length > 1:
            sub = val[0]
            if sub == 4:                          # MAC 型机箱 ID
                out["chassis_id"] = _mac_str(val[1:7])
            elif sub == 7:                        # 本地分配
                out["chassis_id"] = _decode(val[1:])
        elif tlv_type == TLV_PORT and length > 1:
            out["port_id"] = _decode(val[1:])
        elif tlv_type == TLV_TTL and length == 2:
            out["ttl"] = struct.unpack("!H", val)[0]
        elif tlv_type == TLV_PORT_DESC:
            out["port_desc"] = _decode(val)
        elif tlv_type == TLV_SYSTEM_NAME:
            out["system_name"] = _decode(val)
        elif tlv_type == TLV_SYSTEM_DESC:
            out["system_desc"] = _decode(val)
        elif tlv_type == TLV_SYSTEM_CAP and length >= 4:
            caps = struct.unpack("!H", val[2:4])[0]
            out["caps"] = caps
            out["sys_caps"] = caps             # 原始可能力位，用于判定系统类型
        elif tlv_type == TLV_MGMT_ADDR and length >= 9:
            # 1 字节地址族/长度 + 地址串
            alen = val[0] & 0x1F
            if val[1:2] == b"\x01" and alen == 4:      # IPv4
                out["mgmt_ip"] = socket.inet_ntoa(val[2:6])
        elif tlv_type == TLV_ORG_SPECIFIC and length >= 4:
            model = _parse_org_model(val)
            if model and "platform" not in out:
                out["platform"] = model
    if caps:
        out["capability"] = ", ".join(
            name for bit, name in sorted(CAP_NAMES.items()) if caps & bit) or None
    return out


def _parse_org_model(val):
    """从厂商自定义 TLV 中提取型号

    结构：OUI(3) + 子类型(1) + 内容。不同厂商子类型定义不同，
    命中已知 OUI 时按约定取型号字段，否则尝试按可打印字符串兜底。
    """
    oui, sub, body = val[0:3], val[3], val[4:]
    hit = ORG_OUIS.get(oui)
    if hit:
        want, _vendor = hit
        if want is None or want == sub:
            text = _decode(body)
            # 内容常见形如 "H3C S5130-28S-EI" / "S5720-28X-SI"，取其中有意义的部分
            if text:
                return text
    # 兜底：内容里存在可打印的型号样式字符串（字母数字加连字符/斜杠）
    if 0 < len(body) <= 64:
        text = _decode(body)
        if text and _looks_like_model(text):
            return text
    return None


# 型号样式：以字母开头，含至少一个数字，允许 - / _ . 连接（长度上限放宽）
_MODEL_RE = re.compile(
    r"\b[A-Za-z][A-Za-z0-9]*(?:[-/][A-Za-z0-9]+){1,6}\b"
    r"|\b[A-Za-z]{1,8}\d{2,}[A-Za-z0-9-]*\b")

# 明确不是型号的常见词
_NOT_MODEL = {
    "ipv4", "ipv6", "vlan", "vtp", "lldp", "cdp", "mac", "phy", "oui",
    "ieee", "802", "802.3", "8021q", "arp", "dns", "dhcp", "http", "https",
}


def _looks_like_model(text):
    """判断一段文本是否像设备型号"""
    s = (text or "").strip()
    if not (2 < len(s) < 64):
        return False
    low = s.lower()
    if low in _NOT_MODEL:
        return False
    if not re.search(r"\d", s):          # 型号必带数字
        return False
    return bool(_MODEL_RE.search(s))


def extract_model(text, hint=None):
    """从系统描述中提取设备型号

    system_desc 通常是多行，例如：
        H3C Comware Platform Software, Software Version 7.1.070
        H3C S5130S-28S-EI
        Copyright (c) 2004-2021 New H3C Technologies Co., Ltd.
    或思科：
        Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3
        Cisco WS-C2960X-48FPS-L
    返回其中最像型号的一行。
    """
    if not text:
        return None
    lines = [ln.strip() for ln in str(text).replace("\r", "\n").split("\n") if ln.strip()]
    if not lines:
        return None
    # 关键词命中优先：含 hardware / model / pid 的行
    for ln in lines:
        for kw in ("hardware", "model", "pid"):
            i = ln.lower().find(kw)
            if i >= 0:
                cand = ln[i + len(kw):].lstrip(" :\t")
                cand = re.split(r"[,\n]", cand)[0].strip()
                if _looks_like_model(cand):
                    return cand
    # 其次：逐行检查，优先取逗号/分号前的首段（型号通常在最前）
    _NOISE = ("software", "version", "vrp", "copyright", "compiled",
              "license", "release", "rights reserved")
    for ln in lines:
        low = ln.lower()
        if any(low.startswith(k) for k in ("copyright", "compiled", "license")):
            continue
        # 候选顺序：逗号前首段 → 整行
        head = re.split(r"[,;]", ln)[0].strip()
        for cand in (head, ln):
            if not cand:
                continue
            # 候选段自身含软件版本语义则不可信
            if any(k in cand.lower() for k in _NOISE):
                continue
            if _looks_like_model(cand):
                return _tidy_model(cand)
    return None


# 型号后面常见的描述性词尾，需要裁掉
_TRAIL_WORDS = (
    "routing switch", "ethernet switch", "switch", "router", "gateway",
    "access point", "firewall", "wireless", "controller",
)


def _tidy_model(line):
    """裁掉型号尾部的描述性文字，如 'HUAWEI S5720-28X-SI-AC Routing Switch'"""
    s = line.strip()
    low = s.lower()
    for w in _TRAIL_WORDS:
        i = low.rfind(w)
        # 只在词尾位置裁切，且裁完后仍有内容
        if i > 0 and low[i:].strip() == w:
            s = s[:i].strip(" ,;-/")
            low = s.lower()
    return s or None


def extract_os(text):
    """从系统描述（CDP Version / LLDP System Description）中推断系统类型

    常见描述：
        Cisco IOS Software, C2960X Software ..., Version 15.2(7)E3
        H3C Comware Software, Software Version 7.1.070
        Huawei Versatile Routing Platform Software ... VRP (R) software
        Ruijie Networks RGOS ...
    返回如 "IOS"、"Comware" 的短名称，无法识别时为 None。
    """
    if not text:
        return None
    low = str(text).lower()
    for kw, name in OS_RULES:
        if kw in low:
            return name
    return None


def extract_sys_type(info):
    """推导系统类型：LLDP 优先用能力位，其次看描述；CDP 看 Version 描述"""
    caps = info.get("sys_caps") or 0
    if caps & 0x0010:
        return "路由器"
    if caps & 0x0008:
        return "无线控制器" if info.get("protocol") == "cdp" else "WLAN 接入点"
    if info.get("capability"):
        return info["capability"].split(",")[0].strip()
    return extract_os(info.get("system_desc"))


# ------------------------------------------------------------------ CDP
def parse_cdp(payload):
    """解析 CDP v2，返回设备信息字典"""
    out = {}
    if len(payload) < 4:
        return out
    off = 4
    while off + 4 <= len(payload):
        tlv_type, length = struct.unpack("!HH", payload[off:off + 4])
        if length < 4 or off + length > len(payload):
            break
        val = payload[off + 4:off + length]
        if tlv_type == 0x0001:                    # Device ID
            out["system_name"] = _decode(val)
        elif tlv_type == 0x0003:                  # Port ID
            out["port_id"] = _decode(val)
        elif tlv_type == 0x0005:                  # Version / 软件版本与型号
            out["system_desc"] = _decode(val)
        elif tlv_type == 0x0006:                  # Platform
            out["platform"] = _decode(val)
        elif tlv_type == 0x0002 and len(val) >= 4:
            addrs = 0
            if len(val) >= 4:
                addrs = struct.unpack("!I", val[0:4])[0]
            p = 4
            for _ in range(addrs):
                if p + 2 > len(val):
                    break
                proto = val[p]
                plen = val[p + 1]
                addr = val[p + 2:p + 2 + plen]
                p += 2 + plen
                if proto == 1 and plen == 4 and "mgmt_ip" not in out:   # NLPID IPv4
                    out["mgmt_ip"] = socket.inet_ntoa(addr)
        elif tlv_type == 0x000A and length >= 6:  # Native VLAN
            out["native_vlan"] = struct.unpack("!H", val[0:2])[0]
        elif tlv_type == 0x000E:                  # VTP 管理域
            out["vtp_domain"] = _decode(val)
        off += length
    return out


# ------------------------------------------------------------------ 收包
def sniff(iface, seconds=12, stop=None):
    """在 iface 上被动抓包 seconds 秒，返回解析出的邻居列表"""
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock.bind((iface, 0))
        # CDP/LLDP 的目的 MAC 不在网卡多播过滤表中，需临时开启混杂模式才能收到
        try:
            mreq = struct.pack("IHH8s", socket.if_nametoindex(iface),
                               PACKET_ADD_MEMBERSHIP, PACKET_MR_PROMISC, b"")
            sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq,)
        except OSError:
            pass
        sock.settimeout(0.4)
    except OSError as e:
        raise RuntimeError("无法在 %s 上抓包（需要 root）: %s" % (iface, e))

    deadline = time.time() + seconds
    found = {}
    try:
        while time.time() < deadline:
            if stop is not None and stop.is_set():
                break
            try:
                frame = sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(frame) < 14:
                continue
            dst = _mac_str(frame[0:6])
            if dst == LLDP_MULTICAST:
                proto = "lldp"
            elif dst == CDP_MULTICAST:
                proto = "cdp"
            else:
                continue
            etype, off = _strip_vlan(frame)
            if not etype or off is None or len(frame) <= off:
                continue
            if etype != (0x88CC if proto == "lldp" else 0x2000):
                continue
            payload = frame[off:]
            try:
                info = parse_lldp(payload) if proto == "lldp" else parse_cdp(payload)
            except Exception:
                continue
            if not info:
                continue
            info["protocol"] = proto
            info["src_mac"] = _mac_str(frame[6:12])
            # 型号回填：CDP 有独立 Platform TLV，LLDP 多藏于 system_desc
            if not info.get("platform"):
                info["platform"] = extract_model(info.get("system_desc")) or ""
            # 系统类型：能力位 + 软件平台描述
            info["os_type"] = extract_sys_type(info) or ""
            key = (info.get("system_name") or info.get("chassis_id") or info["src_mac"],
                   info.get("mgmt_ip") or "", info.get("port_id") or "")
            info["iface"] = iface
            info["seen"] = time.time()
            found[key] = info
    finally:
        sock.close()
    return list(found.values())


# ------------------------------------------------------------------ 后台线程
class NeighborWatcher(object):
    """周期在各接口上被动收集 CDP/LLDP 邻居并落库"""

    def __init__(self):
        self._stop = threading.Event()
        self._thread = None
        self._busy = set()
        self._busy_lock = threading.Lock()
        self.last_run = 0
        self.last_error = None
        self.run_count = 0
        self.log = log.get("neighbor")

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="neighbor", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _interfaces(self):
        rows = db.query("SELECT iface, id FROM vlans WHERE enabled=1")
        targets = [(r["iface"], r["id"]) for r in rows]
        trunk = ""
        try:
            prow = db.query("SELECT parent FROM vlans WHERE enabled=1 AND parent IS NOT NULL AND parent != \"\" LIMIT 1")
            if prow:
                trunk = prow[0]["parent"] or ""
        except Exception:
            trunk = ""
        if not trunk:
            trunk = db.get_setting("trunk_iface", "eth1") or "eth1"
        targets.insert(0, (trunk, None))
        return targets

    def _scan_trunk(self, iface):
        try:
            items = sniff(iface, seconds=70, stop=self._stop)
            for it in items:
                self._save(iface, None, it)
        except Exception as e:
            self.last_error = "%s: %s" % (iface, e)
            self.log.warning("trunk 接口 %s 采集失败: %s", iface, e)

    def _loop(self):
        # 启动后稍等，避免与首次扫描抢资源
        self._stop.wait(5)
        while not self._stop.is_set():
            interval = 120
            try:
                self.scan_all()
                interval = int(db.get_setting("neighbor_interval", 120) or 120)
            except Exception:
                self.last_error = traceback.format_exc(limit=2)
                self.log.exception("邻居采集轮次失败")
            self._stop.wait(max(30, interval))

    def scan_all(self):
        targets = self._interfaces()
        trunk_thread = None
        for iface, vlan_id in targets:
            if vlan_id is None:
                trunk_thread = threading.Thread(target=self._scan_trunk,
                                                args=(iface,), name="neighbor-trunk", daemon=True)
                trunk_thread.start()
        for iface, vlan_id in targets:
            if vlan_id is None:
                continue
            if self._stop.is_set():
                break
            with self._busy_lock:
                if iface in self._busy:
                    continue
                self._busy.add(iface)
            try:
                items = sniff(iface, seconds=12, stop=self._stop)
                for it in items:
                    self._save(iface, vlan_id, it)
            except Exception as e:
                self.last_error = "%s: %s" % (iface, e)
                self.log.warning("接口 %s 采集失败: %s", iface, e)
            finally:
                with self._busy_lock:
                    self._busy.discard(iface)
        if trunk_thread is not None:
            trunk_thread.join(timeout=85)
        self._prune()
        self.last_run = time.time()
        self.run_count += 1

    def scan_one(self, iface, vlan_id=None, seconds=15):
        """单接口立即采集（供接口调用）；同接口已有采集在跑时直接跳过"""
        with self._busy_lock:
            if iface in self._busy:
                return []
            self._busy.add(iface)
        try:
            items = sniff(iface, seconds=seconds, stop=self._stop)
            for it in items:
                self._save(iface, vlan_id, it)
            return items
        finally:
            with self._busy_lock:
                self._busy.discard(iface)

    def _save(self, iface, vlan_id, it):
        name = it.get("system_name") or ""
        mgmt = it.get("mgmt_ip") or ""
        port = it.get("port_id") or ""
        now = it["seen"]
        desc = it.get("system_desc") or ""
        plat = it.get("platform") or ""
        cap = it.get("capability") or ""
        osv = it.get("os_type") or ""
        with db.transaction() as conn:
            row = conn.execute(
                """INSERT INTO neighbors(vlan_id, iface, protocol, src_mac, chassis_id,
                       system_name, system_desc, platform, capability, os_type, mgmt_ip,
                       port_id, port_desc, native_vlan, online, first_seen, last_seen,
                       seen_count)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,1)
                   ON CONFLICT(iface, system_name, mgmt_ip, port_id) DO UPDATE SET
                       online=1, last_seen=excluded.last_seen,
                       seen_count=neighbors.seen_count+1,
                       vlan_id=COALESCE(excluded.vlan_id, neighbors.vlan_id),
                       src_mac=excluded.src_mac,
                       port_desc=COALESCE(NULLIF(excluded.port_desc, ''), neighbors.port_desc),
                       system_desc=COALESCE(NULLIF(excluded.system_desc, ''), neighbors.system_desc),
                       platform=COALESCE(NULLIF(excluded.platform, ''), neighbors.platform),
                       capability=COALESCE(NULLIF(excluded.capability, ''), neighbors.capability),
                       os_type=COALESCE(NULLIF(excluded.os_type, ''), neighbors.os_type),
                       native_vlan=COALESCE(excluded.native_vlan, neighbors.native_vlan),
                       chassis_id=COALESCE(NULLIF(excluded.chassis_id, ''), neighbors.chassis_id),
                       protocol=excluded.protocol
                   RETURNING seen_count""",
                (vlan_id, iface, it["protocol"], it.get("src_mac"), it.get("chassis_id"),
                 name, desc, plat, cap, osv, mgmt, port, it.get("port_desc", ""),
                 it.get("native_vlan"), now, now)).fetchone()
            if row["seen_count"] == 1:
                conn.execute(
                    "INSERT INTO events(ts,level,type,vlan_id,ip,message) VALUES(?,?,?,?,?,?)",
                    (time.time(), "info", "neighbor_new", vlan_id, None,
                     "发现%s邻居设备 %s（管理地址 %s，接口 %s）%s" % (
                         it["protocol"].upper(), name or it.get("src_mac"),
                         mgmt or "未通告", port or "-", "，接口 " + iface)))

    def backfill_os_type(self):
        """历史数据回填：从 system_desc / capability 中补出系统类型"""
        rows = db.query(
            "SELECT id, system_desc, capability FROM neighbors "
            "WHERE (os_type IS NULL OR os_type='')")
        n = 0
        for r in rows:
            osv = extract_sys_type({"system_desc": r["system_desc"],
                                    "capability": r["capability"]})
            if osv:
                db.execute("UPDATE neighbors SET os_type=? WHERE id=?", (osv, r["id"]))
                n += 1
        return n

    def backfill_platform(self):
        """历史数据回填：从 system_desc 中补出型号"""
        rows = db.query(
            "SELECT id, system_desc FROM neighbors "
            "WHERE (platform IS NULL OR platform='') AND system_desc IS NOT NULL AND system_desc!=''")
        n = 0
        for r in rows:
            model = extract_model(r["system_desc"])
            if model:
                db.execute("UPDATE neighbors SET platform=? WHERE id=?", (model, r["id"]))
                n += 1
        return n

    def _prune(self):
        now = time.time()
        offline = db.query(
            "SELECT id, system_name, mgmt_ip FROM neighbors WHERE online=1 AND last_seen < ?",
            (now - OFFLINE_GRACE,))
        for r in offline:
            db.execute("UPDATE neighbors SET online=0 WHERE id=?", (r["id"],))
            db.add_event("warning", "neighbor_down",
                         "邻居设备 %s（%s）已超时未通告，标记为离线" % (
                             r["system_name"] or "-", r["mgmt_ip"] or "-"))

    def stats(self):
        with self._busy_lock:
            busy = sorted(self._busy)
        return {"last_run": self.last_run, "run_count": self.run_count,
                "busy": busy, "last_error": self.last_error}
