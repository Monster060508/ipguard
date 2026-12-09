# 部署手册

面向内网/实验环境的单机部署。**IPGuard 无登录鉴权**，请只在内网或加反代后暴露。

## 1. 环境要求

| 项 | 要求 | 说明 |
|---|---|---|
| 系统 | Debian 12 / Ubuntu 22.04+ 等 systemd 发行版 | 依赖 `iproute2` 与 NetworkManager 的 `nmcli` |
| Python | 3.10+（在 3.12.3 验证） | 只需 `flask>=2.3,<3.1` |
| 权限 | root，或 `CAP_NET_RAW` + `CAP_NET_ADMIN` | 原始套接字（CDP/LLDP 抓包、ARP 隔离、补充扫描）与 `ip neigh flush` |
| 网卡 | 一个接交换机的 **trunk 口** | 检测范围是各 VLAN 广播域，接 access 口只能看到本 VLAN |
| 端口 | TCP **5000**（固定，写死在 `app.py` 末尾） | 需要放通访问来源 |

系统依赖安装：

```bash
apt-get update
apt-get install -y python3 python3-pip python3-venv iproute2 network-manager
apt-get install -y arp-scan          # 可选，仅在主路径与原始套接字都不可用时兜底
```

`nmcli` 只用于**创建 VLAN 子接口**。缺少它时，已存在的 `ethX.<vid>` 仍可被接管扫描，但页面无法新建 VLAN。可用 `nmcli -v` 确认。

## 2. 安装

```bash
useradd -r -m -d /opt/ipguard -s /usr/sbin/nologin ipguard   # 用 root 运行时也可跳过
install -d -o ipguard -g ipguard /opt/ipguard
cd /opt/ipguard

git clone https://github.com/Monster060508/ipguard.git .
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

mkdir -p data logs
chown -R ipguard:ipguard data logs
```

程序会在 `data/` 建 SQLite 库、在 `logs/` 写 `app.log`（5MB 轮转，保留 3 份），两个目录必须可写。

### 环境变量

| 变量 | 默认 | 用途 |
|---|---|---|
| `IPGUARD_DB` | `<项目>/data/ipguard.db` | 数据库路径，可指向独立数据盘 |
| `IPGUARD_NO_WORKERS` | 未设置 | 设为 `1` 时只加载 Flask、不启后台线程（调试/被 gunicorn 托管时用） |

## 3. 启动

### 方式 A：脚本（推荐给手工运维）

```bash
cd /opt/ipguard
./start.sh          # 后台拉起，等 /api/health 通后打印地址；PID 写入 run.pid
```

`start.sh` 会先按 `run.pid` 结束旧实例，再 `pkill -f "python3 app.py"` 兜底。**旧进程若不在同一 PID 命名空间（如容器/沙箱内），`pkill` 打不到**，需先 `kill "$(cat run.pid)"` 并确认 `ss -ltn | grep :5000` 无输出。

### 方式 B：前台

```bash
cd /opt/ipguard && python3 app.py     # 0.0.0.0:5000
```

### 方式 C：systemd

`/etc/systemd/system/ipguard.service`：

```ini
[Unit]
Description=IPGuard IP conflict monitor
After=network-online.target NetworkManager.service
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/ipguard
ExecStart=/opt/ipguard/.venv/bin/python /opt/ipguard/app.py
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload
systemctl enable --now ipguard
journalctl -u ipguard -f
```

若改用 `User=ipguard` 而非 root，`nmcli con add/up` 通常会被 polkit 拒绝，需要额外授权（例如允许该用户管理网络），否则新建 VLAN 会报「创建连接失败」。

### 方式 D：gunicorn

```bash
.venv/bin/pip install gunicorn
.venv/bin/gunicorn -w 1 --threads 8 -b 0.0.0.0:5000 app:app
```

**必须 `-w 1`**：检测/隔离/邻居监听是进程内单例线程，多 worker 会重复扫描并互相抢 ARP 缓存。

## 4. 初始化配置

1. 浏览器打开 `http://<本机IP>:5000/`，进「系统设置」确认环境卡片：扫描通道应为「内核」或「内核 + 原始套接字」，不是「不可用」。
2. 「VLAN 监测」→ 新建：
   - 名称：`VLAN20-办公区`
   - VLAN ID：`20`（1–4094）
   - 物理网卡：`eth1`（trunk 口，需已存在）
   - 子网：`192.168.20.0/24`
   - 探测 IP：`192.168.20.2`（本机在该 VLAN 的地址，**必须落在子网内**，且不与其他设备冲突）
   - 扫描周期：默认 15 秒，最小 5 秒
3. 交换机侧按需开启 `cdp run` / `lldp run`，否则「网络设备」页无数据。

全局默认值可走接口改，无需重启（`scan_default_interval` 最小 5，`neighbor_interval` 最小 30）：

```bash
curl -X PUT http://127.0.0.1:5000/api/settings \
  -H 'Content-Type: application/json' \
  -d '{"scan_default_interval":15,"neighbor_interval":120,"sound":true}'
```

## 5. 验证

```bash
curl -s http://127.0.0.1:5000/api/health
```

判读：

| 字段 | 期望 |
|---|---|
| `scan_mode` | `full` / `kernel` 正常；`raw` 表示缺 `ip`；`arp-scan` 仅兜底；`none` 不可用 |
| `nmcli` | `true` 才能新建 VLAN |
| `neighbor_count` | 抓包正常时会随直连设备增长 |
| `last_error` | 应为 `null` |

再打开 `#/hosts` 确认表格有数据、`#/neighbors` 能看到直连设备，`tail -f logs/app.log` 无异常堆栈。

## 6. 升级

```bash
cd /opt/ipguard
sqlite3 data/ipguard.db ".backup data/ipguard-$(date +%F).db"   # 先备份
git pull
.venv/bin/pip install -r requirements.txt
systemctl restart ipguard        # 或 ./start.sh
```

改过 `static/` 后浏览器需强刷（`Ctrl+Shift+R`），`index.html` 里 `app.js?v=` / `pages.css?v=` 的版本号要递增才能避开缓存。

## 7. 备份与留存

- 唯一需要备份的是 `data/ipguard.db`，用 `sqlite3 .backup` 而非直接 `cp`（WAL 模式）。
- 自动清理策略（`core/db.py:prune()`）：指标 24 小时、事件 7 天、已解决冲突 2 天、离线邻居 7 天。
- 恢复：停服务 → 用备份覆盖 `data/ipguard.db` → 删除残留 `-wal`/`-shm` → 启动。

## 8. 排障

| 现象 | 原因 / 处理 |
|---|---|
| `scan_mode` 为 `none` | 既无 `ip` 也无 `arp-scan`，且非 root。装 `iproute2`，或给 `CAP_NET_RAW` |
| 页面提示缺 `nmcli` | 装 `network-manager`；非 root 运行时还需 polkit 授权 |
| 新建 VLAN 报「接口未就绪」 | trunk 口名字写错，或 VLAN ID 与交换机不一致；`ip -d link show eth1.20` 核对 |
| 主机表长期为空 | 探测 IP 不在子网、接口没起来、交换机未放行该 VLAN；先 `ip a` 看地址是否落在子网 |
| 「网络设备」一直空 | 交换机没开 CDP/LLDP、接的是 access 口、或进程非 root（无法建原始套接字） |
| 冲突一直不解除 | 该 IP 本轮没被扫到（设备离线）时按设计保持 `open`，可在冲突页手动「已解决」 |
| 端口被占 | `ss -ltnp \| grep :5000` 找占用者；`pkill -f "python3 app.py"` 后重启 |
| 接口 500 报错 | 看 `logs/app.log` 末尾堆栈；常见是库被锁（`database is locked`）或多 worker 抢写 |

## 9. 安全与局限

- 无认证、无 HTTPS，写接口（删 VLAN、隔离 MAC）对能访问 5000 的人全开。对外暴露请前置 Nginx + Basic Auth 或只绑内网。
- 只能发现同广播域内、会响应 ARP 的主机；跨 VLAN/跨路由检测不到。
- CDP/LLDP 是二层协议，只能看到直连设备，且需交换机开启通告。
- 网关若开 proxy ARP，会把网关 MAC 当作应答返回，务必在本段内扫描。
