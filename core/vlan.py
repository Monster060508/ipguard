"""VLAN 子接口管理：基于 NetworkManager(nmcli) 创建/删除，已存在则接管"""
import ipaddress
import os
import shutil
import subprocess
import time

IFACE_DIR = "/sys/class/net"
_RESERVED_V4 = ipaddress.ip_network("0.0.0.0/8")


def run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()
    except FileNotFoundError:
        return 127, "命令不存在: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "命令超时: %s" % " ".join(cmd)
    except OSError as e:
        return 126, "执行失败: %s" % e


def interfaces():
    if not os.path.isdir(IFACE_DIR):
        return []
    return sorted(i for i in os.listdir(IFACE_DIR) if not i.startswith("."))


def physical_interfaces():
    out = []
    for name in interfaces():
        if "." in name or name in ("lo",):
            continue
        out.append(name)
    return out


def validate(subnet, probe_ip):
    net = ipaddress.ip_network(subnet, strict=False)
    ip = ipaddress.ip_address(probe_ip)
    if net.version != 4:
        raise ValueError("仅支持 IPv4")
    if net.prefixlen > 29:
        raise ValueError("子网掩码过大（至少 /29）")
    if ip not in net:
        raise ValueError("探测 IP %s 不在子网 %s 内" % (probe_ip, net))
    if ip in (net.network_address, net.broadcast_address):
        raise ValueError("探测 IP 不能是网络号或广播地址")
    if ip.is_multicast or ip.is_reserved or ip in _RESERVED_V4:
        raise ValueError("探测 IP 不能是组播/保留地址")
    return net, ip


def iface_state(iface):
    path = os.path.join(IFACE_DIR, iface)
    if not os.path.exists(path):
        return "missing"
    try:
        with open(os.path.join(path, "operstate")) as f:
            return f.read().strip()
    except OSError:
        return "unknown"


def iface_ip(iface):
    rc, out = run(["ip", "-4", "-o", "addr", "show", iface])
    if rc != 0:
        return None
    for part in out.split():
        if "/" in part and part.count(".") == 3:
            return part
    return None


def ensure_up(iface):
    run(["ip", "link", "set", iface, "up"])


def create(vid, parent, subnet, probe_ip, conname=None):
    """创建（或接管）VLAN 子接口，返回 (iface, conname, managed)"""
    if not (1 <= int(vid) <= 4094):
        raise ValueError("VLAN ID 范围 1-4094")
    if "/" in parent or not os.path.isdir(os.path.join(IFACE_DIR, parent)):
        raise ValueError("物理网卡 %s 不存在" % parent)
    net, ip = validate(subnet, probe_ip)
    iface = "%s.%d" % (parent, vid)
    conname = conname or ("ipguard-vlan%d" % vid)

    if os.path.exists(os.path.join(IFACE_DIR, iface)):
        ensure_up(iface)
        cur = iface_ip(iface)
        try:
            if not cur or ipaddress.ip_interface(cur).ip not in net:
                run(["ip", "addr", "replace", "%s/%d" % (str(ip), net.prefixlen), "dev", iface])
        except ValueError:
            run(["ip", "addr", "replace", "%s/%d" % (str(ip), net.prefixlen), "dev", iface])
        return iface, conname, 0

    if not shutil.which("nmcli"):
        raise RuntimeError("系统缺少 nmcli，无法创建 VLAN 接口")

    rc, out = run([
        "nmcli", "con", "add", "type", "vlan",
        "con-name", conname, "ifname", iface, "dev", parent, "id", str(vid),
        "ipv4.method", "manual", "ipv4.addresses", "%s/%d" % (str(ip), net.prefixlen),
        "ipv4.never-default", "yes", "connection.autoconnect", "yes",
    ])
    if rc != 0:
        raise RuntimeError("创建连接失败: %s" % out)
    rc, out = run(["nmcli", "con", "up", conname])
    if rc != 0:
        raise RuntimeError("激活连接失败: %s" % out)

    for _ in range(30):
        if os.path.exists(os.path.join(IFACE_DIR, iface)):
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("接口 %s 未就绪" % iface)

    run(["ip", "addr", "replace", "%s/%d" % (str(ip), net.prefixlen), "dev", iface])
    ensure_up(iface)
    return iface, conname, 1


def remove(iface, conname, managed):
    """删除托管接口，返回 (ok, detail)；非托管接口直接成功。"""
    if not managed:
        return True, ""
    errors = []
    if conname:
        rc, out = run(["nmcli", "con", "delete", conname])
        if rc != 0 and "not found" not in out.lower() and "unknown" not in out.lower():
            errors.append("nmcli: %s" % out)
    if os.path.exists(os.path.join(IFACE_DIR, iface)):
        rc, out = run(["ip", "link", "del", iface])
        if rc != 0:
            errors.append("ip: %s" % out)
    if os.path.exists(os.path.join(IFACE_DIR, iface)):
        return False, "；".join(errors) or "接口仍存在"
    return True, ""
