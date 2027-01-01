#!/usr/bin/env bash
# Called from /root/nsb-up.sh every 5 min via the Altare schedule.
# Rebuilds the home-broadband pool when the published YAML is missing or older than TTL.
set -u
TTL="${HB_TTL:-10800}"   # 3h (refresh_hb.py also active-probes nodes)
OUT=/root/world/hb-sub.yaml
LOG=/root/hb/refresh.log

now=$(date +%s)
if [ -f "$OUT" ]; then
  age=$(( now - $(stat -c %Y "$OUT") ))
else
  age=999999
fi
[ "$age" -lt "$TTL" ] && exit 0
pgrep -f "^python3 /root/hb/refresh_hb\.py" >/dev/null 2>&1 && exit 0

nohup python3 /root/hb/refresh_hb.py >> "$LOG" 2>&1 &
