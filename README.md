# IPGuard · IP 冲突探测平台

基于 **Flask + TDesign + ECharts** 的 VLAN 级 IP 冲突持续监测与可视化大屏。

## 功能

| 模块 | 说明 |
|---|---|
| VLAN 管理 | 页面添加 VLAN，自动用 `nmcli` 创建持久化 802.1Q 子接口（`ethX.<vid>`），可启停/删除/改扫描周期 |
| 持续检测 | 按 VLAN 周期（默认 15s）发起 ARP 请求，同一 IP 收到 **多个不同 MAC** 应答即判定冲突 |
| 冲突告警 | 新冲突实时弹出提示 + 声音 + 右侧告警卡片呼吸高亮；支持「确认 / 已解决」 |
| 关注 IP | 对指定 IP 持续盯防，命中冲突时产生 `watch_hit` 事件 |
| 网络设备 | 被动监听 CDP / LLDP 报文，识别直连交换机等设备的基础信息（名称、管理地址、平台型号、通告端口、Native VLAN） |
| 数据大屏 | KPI 卡片、在线主机/冲突趋势、各 VLAN 主机数、冲突分布饼图、实时事件流、在线主机表 |
| 数据留存 | 主机在线状态、冲突历史、事件流、每分钟指标快照（自动清理：指标 24h / 事件 7d） |

## 快速开始

```bash
cd /root/dev/ipguard
pip install -r requirements.txt        # Flask >= 2.3
bash start.sh                           # 后台启动，等健康检查通过后打印地址
# 或前台： python3 app.py               # 监听 0.0.0.0:5000
# 浏览器打开 http://<本机IP>:5000/
```

建议 **root** 权限（创建 VLAN 子接口、AF_PACKET 原始套接字）。非 root 仍可用内核 ARP
主路径完成冲突检测，但 VLAN 创建与 CDP/LLDP 采集会降级。

生产部署（系统依赖、systemd、权限、备份与排障）见 [DEPLOY.md](DEPLOY.md)。

首次启动会自动接管已存在的 `eth1.10`（VLAN 10），也可在页面手动添加：

- 名称：`VLAN20-办公区`
- VLAN ID：`20`
- 物理网卡：`eth1`（trunk 口）
- 子网：`192.168.20.0/24`
- 探测 IP：`192.168.20.2`（本机在该 VLAN 的地址，必须落在子网内）
- 扫描周期：`15` 秒

## 目录结构

```
ipguard/
├── app.py                  # Flask 应用 + REST API
├── DEPLOY.md               # 部署手册（依赖、权限、systemd、排障）
├── core/
│   ├── db.py               # SQLite（WAL）存储层、建表、索引与迁移
│   ├── log.py              # 日志配置（logs/app.log，按大小轮转）
│   ├── vlan.py             # VLAN 子接口创建/删除（nmcli）+ 参数校验
│   ├── scanner.py          # ARP 扫描（内核 ARP 解析为主，AF_PACKET 补充，arp-scan 兜底）
│   ├── neighbor.py         # CDP / LLDP 被动监听与报文解析
│   ├── hostname.py         # NetBIOS / mDNS / PTR 主机名反查
│   ├── defender.py         # 冲突隔离（定向 ARP 下线报文）
│   └── detector.py         # 调度、冲突判定、主机在线跟踪、指标与事件
├── static/
│   ├── index.html          # 数据大屏页面（ES module 内联模板）
│   ├── css/                # base / layout / components / pages 样式
│   ├── js/app.js           # 视图、状态与业务操作
│   ├── js/core/            # api（超时/序号守卫）、format、icons、charts、poll 子模块
│   └── vendor/             # 本地化的 vue / tdesign / echarts（离线可用）
├── tests/                  # unittest 用例（临时库，不碰真实数据）
├── data/ipguard.db         # 运行期数据库（自动创建）
└── logs/app.log
```

## 测试

```bash
python3 -m unittest discover -s tests -v
```

## 检测原理

```
清空该接口的 ARP 邻居缓存（ip neigh flush dev <iface>）
        ↓
对子网内每个地址触发一次内核 ARP 解析（UDP connect + 写 1 字节）
        ↓
读取 /proc/net/arp 中本轮新写入的条目： ip -> {mac1, mac2, ...}
        ↓
|macs| >= 2  →  写入 conflicts（open），产生 critical 事件
该 IP 本轮被扫到且只剩 1 个 MAC  →  置为 resolved，产生 info 事件
```

### 扫描实现分层

| 层级 | 方式 | 耗时（/24） | 说明 |
|---|---|---|---|
| 主路径 | 内核 ARP 解析（`SOCK_DGRAM` + `SO_BINDTODEVICE` + connect） | **0.2–0.4s** | 由内核完成收发与匹配，不丢单播 Reply，无需 root |
| 补充 | `AF_PACKET` 手工构造 ARP Request | ~2.4s | 仅当主路径**扫到 0 台**或不可用时启用，可捕获只发免费 ARP 的主机 |
| 兜底 | `arp-scan` | 数十秒~上百秒 | 前两者都不可用时使用，串行探测 |

### 关键设计点（历史缺陷修复）

- **主动探测 + 精确匹配**：按「发出去的 IP ↔ 收回来 ARP Reply 的 sender_ip」对应，
  不再依赖被动听到 ARP 报文（标准主机只回单播 Reply，被动方案会漏掉绝大多数主机）；
- **不做提前退出**：去掉「第一轮有结果就 `break`」，避免大网段只扫到个别主机；
- **先清缓存再探测**：`ip neigh flush dev <iface>` 一次性清空邻居表，
  防止上一轮的陈旧条目（含已下线主机）被当作在线，同时把 255 次 `ip neigh del` 降为 1 次系统调用；
- **冲突解除要区分场景**：只有该 IP 本轮被扫到且仅剩唯一 MAC 才置 `resolved`，
  本轮没扫到（可能只是离线）保持 `open`，避免「解除 → 重建」事件抖动；
- **结果取并集**：内核探测与原始套接字结果按 `(ip, mac)` 合并，任一成功即视为扫描成功；
- 引擎带看门狗：单次任务超过 180s 强制释放，避免某个 VLAN 永久停扫。

## 网络设备发现（CDP / LLDP）

```
在各 VLAN 子接口上打开 AF_PACKET 原始套接字被动收包
        ↓
只取目的 MAC = 01:80:c2:00:00:0e（LLDP） / 01:00:0c:cc:cc:cc（CDP）
        ↓
解析 TLV：设备名 / 平台型号 / 软件版本 / 管理地址 / 通告端口 / Native VLAN / 设备能力
        ↓
按 (接口, 设备名, 管理地址, 端口) 归并写入 neighbors，超过 5 分钟未再通告标记离线
```

- **纯被动**，不发送任何报文，对现网无影响；
- 默认每 120 秒采集一轮（每轮每接口监听 12 秒），可在「系统设置」调整；
- 支持 802.1Q / 802.1ad 标签剥离，VLAN 子接口与 trunk 物理口均可解析；
- 需在交换机侧开启对端通告：Cisco `cdp run` / `lldp run`，华为/H3C 默认开启 LLDP。

## API

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/overview` | 大屏总览（KPI/趋势/VLAN/冲突/事件） |
| GET | `/api/health` | 运行状态、扫描次数、arp-scan/nmcli 可用性 |
| GET/POST | `/api/vlans` | 列表 / 新增（创建子接口并开始扫描） |
| PATCH/DELETE | `/api/vlans/<id>` | 启停、改周期 / 删除（托管接口会一并删除） |
| POST | `/api/vlans/<id>/scan` | 立即扫描一次（停用的 VLAN 只补扫一轮，不改变启用状态） |
| GET | `/api/hosts` | 主机列表（`vlan_id` / `q` / `online=1|0|all` / `source=device` 过滤，含 CDP/LLDP 设备识别字段） |
| POST | `/api/hosts/<id>/hostname` | 手动重新反查主机名 |
| GET | `/api/conflicts` | 冲突记录（默认仅 open/acked） |
| POST | `/api/conflicts/<id>/ack` | 确认冲突 |
| POST | `/api/conflicts/<id>/resolve` | 手动标记已解决 |
| POST | `/api/conflicts/<id>/kill` | 对指定 MAC 开启 ARP 下线（隔离） |
| POST | `/api/conflicts/<id>/unkill` | 停止隔离 |
| GET/POST/DELETE | `/api/watches` | 重点关注 IP |
| GET | `/api/events` | 事件流 |
| GET/PUT | `/api/settings` | 读取 / 保存系统设置 |
| GET | `/api/interfaces` | 可用物理网卡 |
| GET | `/api/neighbors` | CDP/LLDP 邻居明细（`vlan_id` / `q` / `online` 过滤） |
| GET | `/api/neighbors/summary` | 按设备归并的邻居视图（`vlan_id` / `q` / `online` 过滤） |
| POST | `/api/neighbors/scan` | 立即对已启用 VLAN 各采集一次（异步，约 10 秒） |

## 局限

- 只能发现**同一广播域内、在线且响应 ARP** 的主机；跨 VLAN/跨路由的冲突检测不到；
- 静默主机（防火墙丢弃 ARP）不会出现在主机表；
- 若网关对不可达网段开启 proxy ARP，会把网关 MAC 当作应答返回，需在本段内扫描；
- CDP/LLDP 是二层协议，**只能看到直连设备**，跨跳交换机不可见；
- 交换机若关闭了 CDP/LLDP 通告（或只允许特定端口通告），对应接口上无法发现设备；
- 当前开发服务器仅适合内网/实验环境，生产建议 `gunicorn -w 1 --threads 8 app:app`
  （检测线程为进程内单例，**不要多 worker**）。
