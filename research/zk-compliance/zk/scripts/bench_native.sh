#!/usr/bin/env bash
# RQ11: the same statement run natively instead of proved.
#
# This is the floor for any execution-based design -- a TEE runs exactly this
# code inside an enclave -- so it bounds from below what the confidentiality and
# transferability of a proof cost. It does not model enclave entry, exit o
# attestation overhead, which we cannot measure on this hardware.
#
# The statement is the attested one (quote + IMA appraisal + parse + evaluate),
# with the same evidence bench_table6.sh proves, and the proved time is joined
# from results/table6.json (mode L1).
#
#   wsl -d Ubuntu -e bash .../bench_native.sh
#
# Writes results/rq11_native.tsv.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
R="$(cd "$here/../.." && pwd)"
Z="$here/zkaudit.sh"
D="$(cd "$here/../../../.." && pwd)/dataset/real_world/cisco_ios"
WORK="$HOME/zk-dev/table6"
REPEATS="${REPEATS:-100}"
CONFIGS="${CONFIGS:-bbrb roza bbra soza yoza}"
TSV="$R/results/rq11_native.tsv"
printf "config\tbytes\trepeats\tmean_us\tmin_us\tmax_us\tprove_s\n" > "$TSV"

for name in $CONFIGS; do
    cfg="$D/${name}_rtr.cfg"
    [ -f "$WORK/ev_$name/evidence.json" ] || bash "$R/nos/vm/bench_evidence.sh" "t6-$name" "$cfg" "$WORK/ev_$name" > /dev/null
    line=$(bash "$Z" native "$cfg" --evidence "$WORK/ev_$name/evidence.json" --policy full \
             --repeat "$REPEATS" 2>/dev/null | tail -1)
    [ -n "$line" ] || { echo "no native result for $name" >&2; continue; }
    bytes=$(echo "$line" | cut -f2); mean=$(echo "$line" | cut -f4)
    lo=$(echo "$line" | cut -f5); hi=$(echo "$line" | cut -f6)
    proved=$(python3 -c "import json,sys
rows=json.load(open('$R/results/table6.json'))['rows'] if __import__('os').path.exists('$R/results/table6.json') else []
print(next((str(r['prove_s']) for r in rows if r['config']=='$name' and r['mode']=='L1'), ''))")
    printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$name" "$bytes" "$REPEATS" "$mean" "$lo" "$hi" "$proved" >> "$TSV"
done
column -t "$TSV"
