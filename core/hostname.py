"""主机名解析

内网主机普遍没有可用的 PTR 记录，因此按成功率从高到低依次尝试：
  1. NetBIOS 名称查询（UDP 137，Windows 主机几乎必答）—— 最有效；
  2. mDNS（UDP 5353，苹果设备、Linux/avahi、部分打印机与 IoT）；
  3. 反向 DNS（PTR），仅在前面都失败时用一次，走系统配置的解析器。

传入 iface 时，UDP 探测会绑定到该接口，避免跨 VLAN 串台。
约定：解析失败返回 None，绝不返回 0.0.0.0 / 空串，避免污染展示层。
"""
import fcntl
import ipaddress
import random
import socket
import struct
import threading
import time

CACHE_TTL = 3600                 # 已解析到名字后的缓存有效期（秒）
FAIL_TTL = 600                   # 解析失败后的重试间隔（秒）
CACHE_MAX = 2048                 # 缓存条目上限
MAX_WORKERS = 32                 # 并发解析线程数
TIMEOUT = 0.6                    # 单个协议等待上限（秒）
MAX_PER_ROUND = 128              # 单轮最多解析多少个未知主机，防止拖慢扫描

_cache = {}                      # ip -> (hostname 或 None, 过期时间戳)
_cache_lock = threading.Lock()
_ptr_lock = threading.Lock()     # gethostbyaddr 依赖进程级默认超时，串行化避免互相污染


def _cache_get(ip):
    now = time.time()
    with _cache_lock:
        hit = _cache.get(ip)
        if hit and hit[1] > now:
            return True, hit[0]
    return False, None


def _cache_put(ip, name):
    now = time.time()
    with _cache_lock:
        if len(_cache) >= CACHE_MAX:
            for key in [k for k, v in _cache.items() if v[1] <= now]:
                _cache.pop(key, None)
            while len(_cache) >= CACHE_MAX:
                _cache.pop(next(iter(_cache)), None)
        _cache[ip] = (name, now + (CACHE_TTL if name else FAIL_TTL))


def _iface_ipv4(iface):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        return socket.inet_ntoa(
            fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", iface.encode()[:15]))[20:24])
    except OSError:
        return None
    finally:
        s.close()


def _bind(sock, iface):
    if iface:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\x00")
        except OSError:
            pass


# ------------------------------------------------------------------ 公共接口
def lookup(ip, iface=None, force=False):
    """查询主机名，带进程内缓存；返回 str 或 None"""
    if not force:
        hit, name = _cache_get(ip)
        if hit:
            return name

    name = _resolve(ip, iface)
    _cache_put(ip, name)
    return name


def resolve_many(ips, iface=None, force=False, max_workers=MAX_WORKERS):
    """批量解析，返回 {ip: hostname}（仅包含解析成功的项）"""
    import concurrent.futures as futures

    todo = []
    out = {}
    for ip in ips:
        if not force:
            hit, name = _cache_get(ip)
            if hit:
                if name:
                    out[ip] = name
                continue
        todo.append(ip)

    if not todo:
        return out

    with futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        for ip, name in zip(todo, pool.map(lambda x: lookup(x, iface, force=True), todo)):
            if name:
                out[ip] = name
    return out


def cached(ip):
    """只读缓存，不发包（用于展示层补充）；过期返回 None"""
    hit, name = _cache_get(ip)
    return name if hit else None


# ------------------------------------------------------------------ 内部实现
def _resolve(ip, iface=None):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
        return None

    for fn in (_netbios, _mdns, _ptr):
        try:
            name = fn(ip, iface)
        except (OSError, struct.error, ValueError, UnicodeError):
            name = None
        name = _clean(name)
        if name:
            return name
    return None


def _clean(name):
    """规范化主机名；过滤掉无意义结果"""
    if not name:
        return None
    if isinstance(name, bytes):
        name = name.decode("utf-8", "ignore")
    name = name.strip().strip(".").strip()
    # 去掉 mDNS 的 .local 后缀，让展示更干净
    for suffix in (".local", ".lan", ".localdomain"):
        if name.lower().endswith(suffix) and len(name) > len(suffix):
            name = name[: -len(suffix)]
    if not name or len(name) > 253:
        return None
    if name in ("0.0.0.0", "localhost", "-"):
        return None
    # 至少含一个字母，纯数字/纯符号不算主机名
    if not any(c.isalpha() for c in name):
        return None
    return name


def _encode_dns_name(name):
    out = b""
    for label in name.split("."):
        if not label:
            continue
        raw = label.encode("ascii", "ignore")
        if len(raw) > 63:
            raise ValueError("DNS label 超过 63 字节")
        out += bytes([len(raw)]) + raw
    if len(out) > 255:
        raise ValueError("DNS 名称超过 255 字节")
    return out + b"\x00"


def _decode_dns_name(buf, offset):
    """解析（可能被压缩的）DNS 名称"""
    labels = []
    jumped = False
    origin = offset
    hops = 0
    while offset < len(buf):
        length = buf[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:            # 压缩指针
            if offset + 1 >= len(buf):
                return None, offset + 2
            ptr = ((length & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                origin = offset + 2
                jumped = True
            offset = ptr
            hops += 1
            if hops > 8:                      # 防环
                return None, origin
            continue
        offset += 1
        if offset + length > len(buf):
            return None, origin
        labels.append(buf[offset:offset + length].decode("utf-8", "ignore"))
        offset += length
    return (".".join(labels) if labels else None), (origin if jumped else offset)


# ---- NetBIOS 名称服务（RFC 1002） ----
def _netbios(ip, iface=None):
    txn = random.randint(0, 0xFFFF)
    # 通配符查询 "*"，类型 NBSTAT(0x0021) 类 INET(0x0001)
    q = struct.pack("!HHHHHH", txn, 0x0000, 1, 0, 0, 0)
    q += b"\x20" + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00"
    q += struct.pack("!HH", 0x0021, 0x0001)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        _bind(s, iface)
        s.settimeout(TIMEOUT)
        s.sendto(q, (ip, 137))
        data, _ = s.recvfrom(2048)
    except OSError:
        return None
    finally:
        s.close()

    if len(data) < 57:
        return None
    # 响应结构：问题段(名字 + type + class) 之后才是答案段(名字 + type + class + ttl + rdlength)
    off = 12
    _, off = _decode_dns_name(data, off)
    if off is None:
        return None
    off += 4                                  # 跳过问题段的 type(2) + class(2)
    _, off = _decode_dns_name(data, off)      # 答案段名字（通常是指向问题段的压缩指针）
    if off is None or off + 10 > len(data):
        return None
    rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
    off += 10
    if rtype != 0x0021 or off + rdlen > len(data) or rdlen < 1:
        return None
    num_names = data[off]
    off += 1
    best = None
    for _ in range(num_names):
        if off + 18 > len(data):
            break
        raw = data[off:off + 15]
        suffix = data[off + 15]
        flags = struct.unpack("!H", data[off + 16:off + 18])[0]
        off += 18
        name = raw.decode("ascii", "ignore").strip()
        if not name:
            continue
        is_group = bool(flags & 0x8000)
        # 0x00 = 工作站服务，唯一的单值记录；优先取它
        if suffix == 0x00 and not is_group:
            return name
        if best is None and not is_group:
            best = name
    return best


# ---- mDNS 反向查询 ----
def _mdns(ip, iface=None):
    # 反向 PTR 名字：1.0.168.192.in-addr.arpa
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    txn = 0
    packet = struct.pack("!HHHHHH", txn, 0x0000, 1, 0, 0, 0)
    packet += _encode_dns_name(rev) + struct.pack("!HH", 12, 1)   # PTR / INET

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(TIMEOUT)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _bind(s, iface)
        if iface:
            addr = _iface_ipv4(iface)
            if addr:
                try:
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                                 socket.inet_aton(addr))
                except OSError:
                    pass
        s.sendto(packet, ("224.0.0.251", 5353))
        deadline = time.time() + TIMEOUT
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                break
            if addr[0] != ip:        # 只接受目标主机自己的应答
                continue
            name = _mdns_parse_ptr(data, rev)
            if name:
                return name
    except OSError:
        return None
    finally:
        s.close()
    return None


def _mdns_parse_ptr(data, rev):
    if len(data) < 12:
        return None
    qd, an = struct.unpack("!HH", data[4:8])
    off = 12
    for _ in range(qd):
        _, off = _decode_dns_name(data, off)
        off += 4
    for _ in range(an):
        name, off = _decode_dns_name(data, off)
        if off is None or off + 10 > len(data):
            return None
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        if off + rdlen > len(data):
            return None
        if rtype == 12 and (name or "").lower() == rev.lower():
            target, _ = _decode_dns_name(data, off)
            if target:
                return target
        off += rdlen
    return None


# ---- 反向 DNS ----
def _ptr(ip, iface=None):
    # gethostbyaddr 只能走系统解析器，无法指定接口；用锁保护默认超时不被并发改写
    with _ptr_lock:
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(TIMEOUT)
        try:
            name, _aliases, _addrs = socket.gethostbyaddr(ip)
            return name
        except (OSError, socket.herror, socket.gaierror):
            return None
        finally:
            socket.setdefaulttimeout(old)
