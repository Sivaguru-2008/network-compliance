#!/usr/bin/env bash
# RQ5, verifier side: every threat the verifier's pinning must stop, run
# against the end-to-end receipt that nos/vm/e2e.sh produced (a real device
# quote and IMA log, current guest). Replaces the RQ5 half of the retired
# bench_rq1_rq5.sh, whose receipts used the removed device-signature path.
#
#   wsl -d Ubuntu -e bash .../tests/attacks/verifier_checks.sh
#
# Writes results/rq5_verifier_tests.json.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
R="$(cd "$here/../.." && pwd)"
Z="$R/zk/scripts/zkaudit.sh"
E="$HOME/zk-dev/e2e"
WORK="$HOME/zk-dev/verifier"
mkdir -p "$WORK" && cd "$WORK" || exit 1
RECEIPT="$E/r1.receipt"
[ -f "$RECEIPT" ] || { echo "no end-to-end receipt; run nos/vm/e2e.sh first" >&2; exit 1; }

EV="$E/ev/evidence.json"
AK=$(python3 -c "import json;print(json.load(open('$EV'))['ak_key'])")
NONCE=$(python3 -c "import json;print(json.load(open('$EV'))['nonce'])")
RP=$(bash "$Z" rulepack-hash | awk '{print $1}')
GOLDEN=$(bash "$Z" golden-hash "$E/ev/golden.bin" | awk '{print $1}')
POLICY="threshold:60:high"
sed 's/"value":600/"value":6000/' "$R/reference/rulepack_cis_cisco_ios.json" > weakened_pack.json
WEAK=$(bash "$Z" rulepack-hash weakened_pack.json | awk '{print $1}')
cp "$RECEIPT" tampered.receipt
middle=$(( $(stat -c %s "$RECEIPT") / 2 ))
printf '\xff' | dd of=tampered.receipt bs=1 seek="$middle" conv=notrunc 2> /dev/null
cmp -s "$RECEIPT" tampered.receipt && printf '\x00' | dd of=tampered.receipt bs=1 seek="$middle" conv=notrunc 2> /dev/null
OTHER_AK="04$(od -An -tx1 -N64 /dev/urandom | tr -d ' \n')"
RAND=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
PIN=(--expect-rulepack "$RP" --expect-device "$AK" --expect-golden "$GOLDEN" --expect-nonce "$NONCE"
     --expect-policy "$POLICY" --max-age 864000)

JSONL=rows.jsonl; : > "$JSONL"
check() {  # threat, case, expected, receipt, args...
    local threat="$1" case="$2" expected="$3" receipt="$4"; shift 4
    local out rc observed=REJECT
    out=$(bash "$Z" verify "$receipt" "$@" 2>&1); rc=$?
    [ $rc -eq 0 ] && echo "$out" | grep -q "receipt VALID" && observed=ACCEPT
    python3 -c 'import json,sys; t,c,e,o,m=sys.argv[1:6]; print(json.dumps({"threat":t,"case":c,"expected":e,"observed":o,"result":"PASS" if e==o else "FAIL","message":m}))' \
        "$threat" "$case" "$expected" "$observed" "$(echo "$out" | grep -m1 -oE 'REJECT.*|Error.*' )" >> "$JSONL"
    printf "%-3s %-7s %-7s %s\n" "$threat" "$expected" "$observed" "$case"
}
check "-"  "honest receipt, every public input pinned"            ACCEPT "$RECEIPT" "${PIN[@]}"
check "T1" "receipt bytes tampered (seal/journal)"                REJECT tampered.receipt
check "T2" "quoted by an AK not in the inventory"                 REJECT "$RECEIPT" "${PIN[@]}" --expect-device "$OTHER_AK"
check "T3" "replay: nonce not the one this verifier issued"       REJECT "$RECEIPT" "${PIN[@]}" --expect-nonce "$RAND"
check "T3" "stale: export older than the freshness window"        REJECT "$RECEIPT" "${PIN[@]}" --max-age 1
check "T5" "weaker rule pack demanded (VTY timeout 600->6000)"    REJECT "$RECEIPT" "${PIN[@]}" --expect-rulepack "$WEAK"
check "T5" "a different disclosure policy demanded"               REJECT "$RECEIPT" "${PIN[@]}" --expect-policy "threshold:0:"
check "T5" "a different golden software policy demanded"          REJECT "$RECEIPT" "${PIN[@]}" --expect-golden "$RAND"
python3 - "$JSONL" "$R/results/rq5_verifier_tests.json" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
json.dump({"receipt": "nos/vm/e2e.sh succinct receipt (device testbed evidence)", "rows": rows,
           "passed": sum(r["result"] == "PASS" for r in rows), "total": len(rows)}, open(sys.argv[2], "w"), indent=1)
print(f"{sum(r['result'] == 'PASS' for r in rows)}/{len(rows)} as expected")
sys.exit(0 if all(r["result"] == "PASS" for r in rows) else 1)
PY
