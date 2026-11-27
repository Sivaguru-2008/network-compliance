#!/usr/bin/env bash
# Table 6 (prover and verifier cost vs. config size), re-run with the current
# guest in two modes per config:
#   L0    no attestation (commitment only)
#   L1    with attestation: AK quote verification + IMA replay/appraisal of the
#         testbed VM's post-boot log against P_golden (evidence from
#         nos/vm/bench_evidence.sh; see DECISIONS.md D5)
# Full disclosure, composite receipts, frames transport, po2 20, one run each.
#
#   wsl -d Ubuntu -e bash .../bench_table6.sh
#
# Writes results/table6.json. Run with nothing else on the CPU (stop the VM).
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
R="$(cd "$here/../.." && pwd)"
EV="$R/nos/vm/bench_evidence.sh"
WORK="$HOME/zk-dev/table6"
PO2="${PO2:-19}"; export PO2
IOS="$(cd "$R/../.." && pwd)/dataset/real_world/cisco_ios"
JUNOS="$(cd "$R/../.." && pwd)/dataset/real_world/juniper_junos"
CONFIGS="${CONFIGS:-bbrb roza bbra soza yoza salt}"
mkdir -p "$WORK"
JSONL="$WORK/rows.jsonl"
# RESUME=1 (set by run_all.sh's resume mode) keeps the rows of an interrupted run
# and proves only the cells still missing; otherwise start from nothing.
[ "${RESUME:-0}" = 1 ] && [ -f "$JSONL" ] || : > "$JSONL"
have() { grep -q "\"config\": \"$1\", \"vendor\": \"[A-Za-z]*\", \"mode\": \"$2\".*\"failed\": false" "$JSONL"; }

for name in $CONFIGS; do
    if [ "$name" = salt ]; then
        cfg="$JUNOS/salt.conf"; pack="$R/reference/rulepack_cis_juniper_junos.json"; vendor=Junos
    else
        cfg="$IOS/${name}_rtr.cfg"; pack="$R/reference/rulepack_cis_cisco_ios.json"; vendor=IOS
    fi
    bash "$EV" "t6-$name" "$cfg" "$WORK/ev_$name" > /dev/null
    for mode in L0 L1; do
        if have "$name" "$mode"; then echo "=== $name $mode: done in an earlier attempt"; continue; fi
        extra=()
        [ "$mode" = L1 ] && extra=(--evidence "$WORK/ev_$name/evidence.json")
        log="$WORK/$name.$mode.log"
        : > "$log"
        echo "=== $name $mode"
        bash "$here/prove_measure.sh" "$cfg" full composite "$PO2" "$log" --rulepack "$pack" --transport frames \
            "${extra[@]}" > /dev/null 2>&1
        python3 - "$name" "$vendor" "$mode" "$cfg" "$log" >> "$JSONL" <<'PY'
import json, os, re, sys
name, vendor, mode, cfg, log = sys.argv[1:6]
t = open(log).read()
def g(p, cast=float):
    m = re.search(p, t, re.M)
    return cast(m.group(1)) if m else None
print(json.dumps({
    "config": name, "vendor": vendor, "mode": mode, "bytes": os.path.getsize(cfg),
    "segments": g(r"^segments\s+(\d+)", int), "total_cycles": g(r"^cycles\s+total (\d+)", int),
    "user_cycles": g(r"user (\d+)", int), "prove_s": g(r"^prove time\s+([\d.]+)"),
    "verify_ms": g(r"^verify time\s+([\d.]+)"), "seal_bytes": g(r"^seal size\s+(\d+)", int),
    "peak_rss_mib": g(r"^peak RSS\s+(\d+)", int), "failed": "PROVE FAILED" in t,
}))
PY
        tail -1 "$JSONL"
    done
done
python3 - "$JSONL" "$R/results/table6.json" "$WORK" <<'PY'
import datetime, json, os, re, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
for r in rows:
    # Wall time of the cell, from its own log: start stamp to last write. Kept for
    # cells proved in an earlier, interrupted attempt too, so the artifact's runtime
    # can count them (DECISIONS.md D13).
    log = os.path.join(sys.argv[3], f"{r['config']}.{r['mode']}.log")
    m = re.search(r"^=== (\S+) prove", open(log).read(), re.M) if os.path.exists(log) else None
    if m:
        start = datetime.datetime.fromisoformat(m.group(1)).timestamp()
        r["wall_s"] = round(os.path.getmtime(log) - start, 1)
json.dump({"receipt_kind": "composite", "policy": "full", "po2": int(os.environ.get("PO2", "19")), "runs_per_cell": 1,
           "L1_evidence": "host swtpm replaying the testbed VM's IMA log (nos/vm/bench_evidence.sh)",
           "rows": rows}, open(sys.argv[2], "w"), indent=1)
PY
