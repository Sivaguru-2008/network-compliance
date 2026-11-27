#!/usr/bin/env bash
# RQ6 (fleet scaling), leaf format v2: enrol eight devices (one AK each), prove
# each under the per-device threshold policy with attestation (quote + IMA
# appraisal against the golden policy), then aggregate fleets of 2, 4 and 8.
#
#   wsl -d Ubuntu -e bash .../bench_fleet_scaling.sh
#
# Device evidence comes from nos/vm/bench_evidence.sh (a host swtpm replaying the
# testbed VM's IMA log), one persistent AK per device. Writes
# results/rq6_fleet_scaling.{tsv,json}. Device proofs are reused if present and
# newer than the guest image.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
Z="$here/zkaudit.sh"
EV="$here/../../nos/vm/bench_evidence.sh"
D="$(cd "$here/../../../.." && pwd)/dataset/real_world/cisco_ios"
OUT="$(cd "$here/../../results" && pwd)"
WORK="$HOME/zk-dev/fleet"
PO2="${PO2:-19}"
DEVICES="${DEVICES:-bbrb rozb roza pozb poza bbra gozb goza}"
GUEST="${CARGO_TARGET_DIR:-$HOME/zk-target}/riscv-guest/zkaudit-methods/zkaudit-guest/riscv32im-risc0-zkvm-elf/release/zkaudit-guest.bin"
mkdir -p "$WORK" && cd "$WORK"

# -- enrol and prove each device ------------------------------------------
for name in $DEVICES; do
    if [ "$name.thr.receipt" -nt "$GUEST" ] && grep -q "prove time" "$name.thr.log" 2> /dev/null; then
        echo "=== reusing $name"
    else
        bash "$EV" "$name" "$D/${name}_rtr.cfg" "$WORK/ev_$name" > /dev/null
        echo "=== proving $name"
        bash "$Z" prove "$D/${name}_rtr.cfg" --policy threshold:80:high --evidence "$WORK/ev_$name/evidence.json" \
            --transport frames --po2 "$PO2" --receipt "$WORK/$name.thr.receipt" > "$WORK/$name.thr.log" 2>&1
    fi
    grep -E "^segments|^prove time" "$WORK/$name.thr.log" | tr '\n' ' '; echo
done

# -- aggregate fleets of increasing size ----------------------------------
TSV="$OUT/rq6_fleet_scaling.tsv"
printf "devices\tmember_segments\tprove_s\tverify_ms\tseal_bytes\tfleet_segments\tfleet_cycles\tsatisfied\n" > "$TSV"
for n in 2 4 8; do
    receipts=""; segs=0
    for name in $(echo $DEVICES | cut -d' ' -f1-$n); do
        receipts="$receipts $WORK/$name.thr.receipt"
        segs=$(( segs + $(grep -m1 "^segments" "$WORK/$name.thr.log" | awk '{print $2}') ))
    done
    echo "=== fleet of $n ($segs member segments)"
    log="$WORK/fleet_$n.log"
    bash "$Z" prove-fleet $receipts --fleet-policy count --max-age 86400 --po2 "$PO2" \
        --receipt "$WORK/fleet_$n.receipt" > "$log" 2>&1
    if grep -q "prove time" "$log"; then
        printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$n" "$segs" \
            "$(grep -m1 'prove time' "$log" | awk '{print $3}')" \
            "$(grep -m1 'verify time' "$log" | awk '{print $3}')" \
            "$(grep -m1 'seal size' "$log" | awk '{print $3}')" \
            "$(grep -m1 '^segments' "$log" | awk '{print $2}')" \
            "$(grep -m1 '^cycles' "$log" | awk '{print $3}')" \
            "$(grep -m1 'satisfied  ' "$log" | awk '{print $2}')" >> "$TSV"
    else
        printf "%s\t%s\tFAILED\t\t\t\t\t\n" "$n" "$segs" >> "$TSV"
        tail -3 "$log"
    fi
done
python3 - "$TSV" "$OUT/rq6_fleet_scaling.json" <<'PY'
import csv, json, sys
rows = list(csv.DictReader(open(sys.argv[1]), delimiter="\t"))
json.dump({"leaf_format": "SHA-256(Dom_leaf || pk_AK), Dom_leaf = zkNetAudit/fleet-leaf/v2",
           "member_evidence": "host swtpm replaying the testbed VM IMA log (nos/vm/bench_evidence.sh)",
           "rows": rows}, open(sys.argv[2], "w"), indent=1)
PY
column -t "$TSV"
