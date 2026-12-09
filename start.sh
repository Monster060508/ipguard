#!/usr/bin/env bash
# IPGuard 启动脚本
set -e
cd "$(dirname "$0")"
mkdir -p data logs

if [ "$(id -u)" != "0" ]; then
  echo "警告：非 root 运行，VLAN 子接口创建与 CDP/LLDP 抓包可能不可用" >&2
fi

# 停掉旧实例（按 PID 文件优先，再兜底按命令行）
if [ -f run.pid ] && kill -0 "$(cat run.pid)" 2>/dev/null; then
  kill "$(cat run.pid)" 2>/dev/null || true
  sleep 1
fi
pkill -f "python3 app.py" 2>/dev/null || true
sleep 1

nohup python3 app.py >> logs/app.log 2>&1 &
echo $! > run.pid

for _ in $(seq 1 20); do
  if curl -sf -m 1 http://127.0.0.1:5000/api/health >/dev/null 2>&1; then
    echo "IPGuard 已启动： http://$(hostname -I | awk '{print $1}'):5000/  (pid $(cat run.pid))"
    exit 0
  fi
  sleep 0.5
done
echo "启动超时，请查看 logs/app.log" >&2
exit 1
