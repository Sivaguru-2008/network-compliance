#!/usr/bin/env bash
# Prove one config and record time + peak memory (RQ1).
#
#   prove_measure.sh <config> <policy> <kind> <po2> <log file> [extra zkaudit prove flags...]
set -uo pipefail
config="$1"; policy="$2"; kind="$3"; po2="$4"; log="$5"
export PATH="$HOME/.risc0/bin:$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/zk-target}"
cd "$(dirname "$0")/.."
mkdir -p "$(dirname "$log")"

bin="$CARGO_TARGET_DIR/release/zkaudit"
receipt="$HOME/zk-receipts/$(basename "$config").$policy.$kind.po2-$po2.bin"
mkdir -p "$(dirname "$receipt")"

# Sample resident memory every 0.5 s and report the peak. The proving itself
# runs in RISC Zero's separate r0vm process, so both are summed.
peak_file=$(mktemp)
echo 0 > "$peak_file"
(
    while sleep 0.5; do
        rss=$(ps -o rss= -C zkaudit,r0vm 2>/dev/null | awk '{s+=$1} END {print s+0}')
        [ "$rss" -gt "$(cat "$peak_file")" ] && echo "$rss" > "$peak_file"
    done
) &
sampler=$!

{
    echo "=== $(date -Is) prove $(basename "$config") policy=$policy kind=$kind po2=$po2"
    status=0
    "$bin" prove "$config" --policy "$policy" --kind "$kind" --po2 "$po2" --receipt "$receipt" "${@:6}" || status=$?
    kill "$sampler" 2>/dev/null || true
    if [ "$status" -ne 0 ]; then
        echo "PROVE FAILED (exit $status)$( [ "$status" -eq 137 ] || dmesg 2>/dev/null | tail -3 | grep -q 'Killed process.*r0vm' && echo ': r0vm was OOM-killed')"
    fi
    echo "peak RSS          $(( $(cat "$peak_file") / 1024 )) MiB"
    echo "receipt file      $receipt"
} 2>&1 | tee -a "$log"
rm -f "$peak_file"
