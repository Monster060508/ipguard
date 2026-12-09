"""ARP 扫描器

主用实现：AF_PACKET 原始套接字。
  1) 先尝试内核 ARP 探测（PF_INET + SOCK_DGRAM，connect + 写 1 字节），
     由内核完成"发请求 / 收应答 / 匹配"全过程，结果直接读 /proc/net/arp，
     无需 root、不受单播 Reply 丢包影响，速度快；
  2) 内核探测不可用时退回纯手工原始套接字扫描：一次性并发送出整段 ARP Request，
     按"发出去的 IP ↔ 收回来的 ARP Reply 的 sender_ip"匹配，
     并额外抓取同网段内主机自发产生的 ARP 报文（免费 ARP / 冲突抢占通告）；
  3) 以上都失败的兜底：调用 arp-scan（串行，慢，仅在原始套接字不可用时启用）。

并发调度：一段 /24 的探测以线程池分批并行，单个 VLAN 的完整一轮控制在 3 秒量级。
"""
import concurrent.futures as futures
import fcntl
import ipaddress
import os
import re
import shutil
import socket
import struct
import subprocess
import threading
import time

from . import log

ETH_P_ARP = 0x0806
ETH_P_IP = 0x0800
SIOCGIFADDR = 0x8915
ARP_REQUEST = 1
ARP_REPLY = 2

_OUI_CACHE = None
_OUI_PATHS = [
    "/usr/share/arp-scan/ieee-oui.txt",
    "/usr/share/nmap/nmap-mac-prefixes",
    "/usr/share/wireshark/manuf",
]


# ------------------------------------------------------------------ 工具
def iface_mac(iface):
    with open("/sys/class/net/%s/address" % iface) as f:
        return f.read().strip().lower()


def iface_ipv4(iface):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        data = struct.pack("256s", iface[:15].encode())
        res = fcntl.ioctl(s.fileno(), SIOCGIFADDR, data)
        return socket.inet_ntoa(res[20:24])
    except OSError:
        return None
    finally:
        s.close()


def load_oui():
    global _OUI_CACHE
    if _OUI_CACHE is not None:
        return _OUI_CACHE
    table = {}
    for path in _OUI_PATHS:
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = re.split(r"\s+", line, 1)
                    if len(parts) < 2:
                        continue
                    prefix, name = parts[0].replace(":", "").replace("-", "").upper(), parts[1]
                    if len(prefix) in (6,):
                        table[prefix] = name.split("/")[0].strip()
            if table:
                break
        except OSError:
            continue
    _OUI_CACHE = table
    return table


def vendor_of(mac):
    key = mac.replace(":", "").replace("-", "").upper()[:6]
    name = load_oui().get(key)
    if not name:
        return "Unknown"
    return name


# ------------------------------------------------------------------ 原始 ARP 扫描
def _build_request(src_mac, src_ip, dst_ip):
    eth = struct.pack("!6s6sH",
                      b"\xff" * 6,                             # dst: broadcast
                      bytes.fromhex(src_mac.replace(":", "")),  # src: 本机
                      ETH_P_ARP)
    arp = struct.pack("!HHBBH6s4s6s4s",
                      1, 0x0800, 6, 4, 1,
                      bytes.fromhex(src_mac.replace(":", "")),
                      socket.inet_aton(src_ip),
                      b"\x00" * 6,
                      socket.inet_aton(dst_ip))
    return eth + arp


def _ip_key(ip):
    return tuple(int(p) for p in ip.split("."))


def _read_proc_arp(iface):
    """读取内核 ARP 表，返回 {ip: [mac, ...]}（仅 atf_complete 且 MAC 非全零）"""
    table = {}
    try:
        with open("/proc/net/arp", "r") as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if len(parts) < 6:
                    continue
                ip, flags, mac, dev = parts[0], parts[2], parts[3], parts[5]
                if dev != iface:
                    continue
                try:
                    if not (int(flags, 16) & 0x2):     # ATF_COM：已完成解析
                        continue
                except ValueError:
                    continue
                if mac in ("00:00:00:00:00:00", ""):
                    continue
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    continue
                table.setdefault(ip, set()).add(mac.lower())
    except (OSError, ValueError):
        pass
    return table


def _kernel_probe(iface, targets, timeout=1.2):
    """用内核 UDP 套接字触发一次 ARP 解析（SOCK_DGRAM + bind + connect + 写 1 字节）

    内核会自行发送 ARP Request，收到 Reply 后写入 ARP 表；这里只负责"催一发"。
    connect() 返回即表示 ARP 解析已完成（成功则邻居表里有 mac，失败则为 FAILED）。
    """
    ok = 0
    for ip in targets:
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\x00")
            s.bind(("0.0.0.0", 0))     # 必须显式绑定，否则 SO_BINDTODEVICE 不生效
            s.settimeout(timeout)
            s.connect((ip, 9))         # discard 端口，仅用于触发 ARP
            ok += 1
            try:
                s.send(b"\x00")
            except OSError:
                pass
        except OSError:
            continue
        finally:
            if s is not None:
                s.close()
    return ok


def _flush_arp(iface):
    """一次性清空该接口邻居表（O(1) 系统调用），避免上一轮陈旧条目被误判在线

    返回 False 表示 flush 失败；调用方应把本轮结果视为不可信。
    """
    exe = shutil.which("ip")
    if not exe:
        return False
    try:
        p = subprocess.run([exe, "neigh", "flush", "dev", iface],
                           capture_output=True, timeout=3)
        return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def kernel_scan(iface, subnet, batch=256, parallel=64, flush=True):
    """内核辅助探测：速度快、无需 root，返回 (results, err)"""
    net = ipaddress.ip_network(subnet, strict=False)
    src_ip = iface_ipv4(iface)
    if not src_ip:
        return None, "接口 %s 没有 IPv4 地址" % iface
    if ipaddress.ip_address(src_ip) not in net:
        return None, "接口地址 %s 不在子网 %s 内" % (src_ip, subnet)

    hosts = [str(h) for h in net.hosts() if str(h) != src_ip]
    if not hosts:
        return [], None

    # 关键：先清掉上一轮遗留的 ARP 条目，否则已下线主机会因缓存命中被误报在线
    # 非 root 环境 flush 可能被拒（NET_ADMIN），此时退化为依赖内核重新解析
    if flush and not _flush_arp(iface):
        log.get("scanner").warning("接口 %s 清理 ARP 缓存失败，结果可能含陈旧条目", iface)

    probed = 0
    chunks = [hosts[i:i + batch] for i in range(0, len(hosts), batch)]
    if chunks:
        with futures.ThreadPoolExecutor(max_workers=parallel) as pool:
            for n in pool.map(lambda c: _kernel_probe(iface, c), chunks):
                probed += n

    if probed == 0:
        return None, "内核探测不可用（无法在 %s 上发送）" % iface

    # 轮询等待 ARP 表稳定：连续两次条目数不变（且已有结果）或到达上限即停
    table = {}
    last_n = -1
    stable = 0
    deadline = time.time() + 2.5
    while time.time() < deadline:
        table = _read_proc_arp(iface)
        n = sum(len(v) for v in table.values())
        if n == last_n:
            stable += 1
            if stable >= 2 and n > 0:
                break
        else:
            stable = 0
            last_n = n
        time.sleep(0.1)

    src_mac = iface_mac(iface)
    target_set = set(hosts)
    results = []
    for ip in sorted(table, key=_ip_key):
        if ip not in target_set:
            continue
        for mac in sorted(table[ip]):
            if mac == src_mac:
                continue
            results.append({"ip": ip, "mac": mac, "vendor": vendor_of(mac)})
    return results, None


def raw_scan(iface, subnet, rounds=2, wait=1.6, rate=0.002, passive=True):
    """纯手工原始套接字扫描（需要 root）

    修复要点：
      - 主动发送 ARP Request 后，按 Reply 的 sender_ip 匹配，而不是依赖被动流量；
      - 额外解析本段内主机自发的 ARP（含 Request / 免费 ARP），用于捕获
        不回应探测但会主动通告的地址，以及冲突抢占时的双 MAC 现象；
      - 不再因"第一轮有结果"提前退出，两轮均执行以补全遗漏主机；
      - 收包超时延长到 wait，避免高负载下 Reply 丢失。
    """
    net = ipaddress.ip_network(subnet, strict=False)
    src_mac = iface_mac(iface)
    src_ip = iface_ipv4(iface)
    if not src_ip:
        return None, "接口 %s 没有 IPv4 地址" % iface
    if ipaddress.ip_address(src_ip) not in net:
        return None, "接口地址 %s 不在子网 %s 内" % (src_ip, subnet)

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
        sock.bind((iface, 0))
        sock.settimeout(0.15)
    except (socket.error, OSError) as e:
        return None, "无法创建原始套接字（需要 root）: %s" % e

    hosts = [str(h) for h in net.hosts() if str(h) != src_ip]
    targets = set(hosts)
    found = {}

    def _collect(frame, allow_request):
        info = _parse_arp(frame)
        if not info:
            return
        sip, smac, op = info
        if sip not in targets:      # 网关 / 其它 VLAN 泄漏过来的报文不计入
            return
        if smac == src_mac:
            return
        if op == ARP_REPLY or allow_request:
            found.setdefault(sip, set()).add(smac)

    try:
        for _ in range(max(1, rounds)):
            for ip in hosts:
                try:
                    sock.send(_build_request(src_mac, src_ip, ip))
                except OSError:
                    pass
                time.sleep(rate)

            deadline = time.time() + wait
            errs = 0
            while time.time() < deadline:
                try:
                    frame = sock.recv(2048)
                except socket.timeout:
                    continue
                except OSError:
                    errs += 1
                    if errs >= 3:   # 单次 EINTR 不终止整轮
                        break
                    continue
                errs = 0
                _collect(frame, allow_request=passive)
    finally:
        sock.close()

    results = []
    for ip in sorted(found, key=_ip_key):
        for mac in sorted(found[ip]):
            results.append({"ip": ip, "mac": mac, "vendor": vendor_of(mac)})
    return results, None


def _parse_arp(frame):
    """解析 ARP 帧，返回 (sender_ip, sender_mac, op)，非 ARP 返回 None"""
    if len(frame) < 42:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    while ethertype in (0x8100, 0x88A8):      # VLAN 标签兜底剥离
        if len(frame) < offset + 4:
            return None
        ethertype = struct.unpack("!H", frame[offset + 2:offset + 4])[0]
        offset += 4
    if ethertype != ETH_P_ARP or len(frame) < offset + 28:
        return None
    arp = frame[offset:offset + 28]
    op = struct.unpack("!H", arp[6:8])[0]
    if op not in (ARP_REQUEST, ARP_REPLY):
        return None
    sha = ":".join("%02x" % b for b in arp[8:14])
    spa = socket.inet_ntoa(arp[14:18])
    if spa == "0.0.0.0":
        return None
    return spa, sha, op


def _parse_reply(frame):
    """兼容旧接口：仅返回 (sender_ip, sender_mac) 的 ARP Reply"""
    if len(frame) < 42:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    while ethertype in (0x8100, 0x88A8):      # 单/双 VLAN 标签
        if len(frame) < offset + 4:
            return None
        ethertype = struct.unpack("!H", frame[offset + 2:offset + 4])[0]
        offset += 4
    if ethertype != ETH_P_ARP or len(frame) < offset + 28:
        return None
    arp = frame[offset:offset + 28]
    if struct.unpack("!H", arp[6:8])[0] != ARP_REPLY:
        return None
    sha = ":".join("%02x" % b for b in arp[8:14])
    spa = socket.inet_ntoa(arp[14:18])
    return spa, sha


# ------------------------------------------------------------------ arp-scan 兜底
BIN_CANDIDATES = ["arp-scan", "/usr/sbin/arp-scan", "/usr/bin/arp-scan", "/usr/local/sbin/arp-scan"]
LINE_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s*(.*)$")


def binary():
    for c in BIN_CANDIDATES:
        p = shutil.which(c) if os.path.basename(c) == c else (c if os.path.exists(c) else None)
        if p:
            return p
    return None


def available():
    return binary() is not None


def scan_mode():
    """探测实际可用的扫描通道，用于前端展示真实能力

    kernel：内核 ARP 探测（主路径，无需 root）
    raw   ：AF_PACKET 原始套接字（需 root/CAP_NET_RAW，用于补充与排查）
    arp-scan：仅当上面两者都不可用时的兜底
    """
    kernel = shutil.which("ip") is not None
    raw = hasattr(socket, "AF_PACKET") and getattr(os, "geteuid", lambda: 1)() == 0
    if kernel and raw:
        return "full"
    if kernel:
        return "kernel"
    if raw:
        return "raw"
    if binary():
        return "arp-scan"
    return "none"


def arp_scan(iface, subnet, retry=2, timeout=90):
    exe = binary()
    if not exe:
        return [], "未安装 arp-scan"
    cmd = [exe, "-q", "--retry", str(retry), "--timeout", "300", "-I", iface, subnet]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [], "arp-scan 超时"
    except OSError as e:
        return [], "执行失败: %s" % e

    out = (p.stdout or "") + "\n" + (p.stderr or "")
    results = []
    for line in out.splitlines():
        m = LINE_RE.match(line.strip())
        if m:
            results.append({"ip": m.group(1), "mac": m.group(2).lower(),
                            "vendor": m.group(3).strip() or "Unknown"})
    if not results and p.returncode != 0:
        err = (p.stderr or "").strip().splitlines()
        return [], (err[0] if err else "arp-scan 退出码 %d" % p.returncode)
    return results, None


# ------------------------------------------------------------------ 对外接口
def _merge(base, extra):
    """按 (ip, mac) 合并两组结果，保留已知 vendor"""
    table = {}
    for r in list(base or []) + list(extra or []):
        item = table.setdefault((r["ip"], r["mac"]), dict(r))
        if not item.get("vendor") or item["vendor"] == "Unknown":
            item["vendor"] = r.get("vendor") or "Unknown"
    return [table[k] for k in sorted(table, key=lambda x: (_ip_key(x[0]), x[1]))]


def scan(iface, subnet, retry=2, timeout=None, passive=True):
    """一次完整扫描：内核探测为主，原始套接字按需补充

    策略说明：
      - 内核探测 < 1s、无需 root，先跑一次拿到绝大多数主机；
      - 原始套接字每轮约 1.2s（两轮），较慢，仅在内核探测**没扫到任何主机**
        或**内核探测不可用**时才启用，用于捕获"不回应探测、只主动通告免费 ARP"
        的对象，以及排查内核路径异常；
      - 两种主动探测都失败时才退回 arp-scan。
    """
    errors = []

    kernel_results, kerr = kernel_scan(iface, subnet)
    if kerr:
        errors.append("内核探测: %s" % kerr)

    need_raw = kernel_results is None or len(kernel_results) == 0
    raw_results = None
    if need_raw:
        raw_results, rerr = raw_scan(iface, subnet, rounds=2, wait=1.2, passive=passive)
        if rerr:
            errors.append("原始套接字: %s" % rerr)

    if kernel_results is not None or raw_results is not None:
        if errors:
            log.get("scanner").info("扫描 %s 部分降级：%s", iface, "；".join(errors))
        return _merge(kernel_results, raw_results), None

    # 两种主动探测都不可用，退回 arp-scan；超时按网段规模换算
    if timeout is None:
        try:
            count = ipaddress.ip_network(subnet, strict=False).num_addresses
        except ValueError:
            count = 256
        timeout = max(90, min(600, count // 10))
    fallback, ferr = arp_scan(iface, subnet, retry=retry, timeout=timeout)
    if not ferr:
        return fallback, None
    errors.append("arp-scan: %s" % ferr)
    return [], "；".join(errors)
