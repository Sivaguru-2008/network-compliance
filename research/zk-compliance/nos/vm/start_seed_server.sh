#!/usr/bin/env bash
set -u
V="$HOME/nos/vm"
HTTP_PORT="${VM_HTTP_PORT:-8123}"
pkill -f "http.server $HTTP_PORT" 2>/dev/null || true
mkdir -p "$V/seed"
cd "$V/seed"
nohup python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 > "$V/seed.log" 2>&1 &
sleep 1
ps aux | grep "$HTTP_PORT" | grep -v grep || true
