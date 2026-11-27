#!/usr/bin/env bash
# RQ7 (proof-level half): what a rule-pack revision does to existing proofs.
#
#   wsl -d Ubuntu -e bash /mnt/d/sih/research/zk-compliance/zk/scripts/bench_rulepack_evolution.sh
#
# For one configuration, at L0 (no attestation: what is under test is H(R)
# pinning, and a pack revision does not touch the evidence):
#   1. prove under R_t, verify pinning H(R_t)        -- accepted
#   2. verify the SAME receipt pinning H(R_t+1)      -- must be refused
#   3. prove under R_t+1, verify pinning H(R_t+1)    -- accepted
# and record the cost of re-proving. Writes results/rq7_reproving.tsv.
#
# `analysis/rulepack_evolution.py` writes the R_t+1 pack and measures how many
# verdicts actually move; run it first.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
Z="$here/zkaudit.sh"
REF="$(cd "$here/../../reference" && pwd)"
OUT="$(cd "$here/../../results" && pwd)"
D="$(cd "$here/../../../.." && pwd)/dataset/real_world/cisco_ios"
WORK="$HOME/zk-dev/evolution"
PO2="${PO2:-19}"
DEV="${ZKAUDIT_DEV:-bbrb}"
CFG="$D/${DEV}_rtr.cfg"
OLD="$REF/rulepack_cis_cisco_ios.json"
NEW="$REF/rulepack_cis_cisco_ios_v2.json"
OOV="$REF/rulepack_cis_cisco_ios_v3.json"   # adds a control the guest cannot evaluate
mkdir -p "$WORK" && cd "$WORK"

[ -f "$NEW" ] || { echo "missing $NEW -- run analysis/rulepack_evolution.py first"; exit 1; }

H_OLD=$(bash "$Z" rulepack-hash "$OLD" | awk '{print $1}')
H_NEW=$(bash "$Z" rulepack-hash "$NEW" | awk '{print $1}')
echo "H(R_t)   $H_OLD"
echo "H(R_t+1) $H_NEW"
[ "$H_OLD" != "$H_NEW" ] || { echo "FAIL: the revision did not change the pack hash"; exit 1; }

prove_under() {  # pack, receipt, log
    ZKAUDIT_RULEPACK="$1" bash "$Z" prove "$CFG" --policy full \
        --transport frames --po2 "$PO2" --receipt "$2" > "$3" 2>&1
}

echo "=== proving under R_t"
prove_under "$OLD" "$WORK/$DEV.rt.receipt" "$WORK/$DEV.rt.log"
echo "=== proving under R_t+1"
prove_under "$NEW" "$WORK/$DEV.rt1.receipt" "$WORK/$DEV.rt1.log"

verdict() {  # receipt, expected hash -> accepted|refused
    if bash "$Z" verify "$1" --expect-rulepack "$2" > "$WORK/verify.log" 2>&1; then echo accepted; else echo refused; fi
}

OLD_UNDER_OLD=$(verdict "$WORK/$DEV.rt.receipt" "$H_OLD")
OLD_UNDER_NEW=$(verdict "$WORK/$DEV.rt.receipt" "$H_NEW")
NEW_UNDER_NEW=$(verdict "$WORK/$DEV.rt1.receipt" "$H_NEW")
NEW_UNDER_OLD=$(verdict "$WORK/$DEV.rt1.receipt" "$H_OLD")

# A revision that steps outside the guest's baseline vocabulary: the guest must
# refuse rather than guess, and supporting it needs a new guest program.
if [ -f "$OOV" ]; then
    if ZKAUDIT_RULEPACK="$OOV" bash "$Z" execute "$CFG" > "$WORK/oov.log" 2>&1; then
        OOV_RESULT="accepted (unexpected)"
    else
        OOV_RESULT="refused: $(grep -o 'EvalError([^)]*)' "$WORK/oov.log" | head -1)"
    fi
else
    OOV_RESULT="not tested (no v3 pack)"
fi
echo "out-of-vocabulary revision: $OOV_RESULT"

TSV="$OUT/rq7_reproving.tsv"
{
    printf "check\tresult\texpected\n"
    printf "R_t receipt, verifier pins H(R_t)\t%s\taccepted\n" "$OLD_UNDER_OLD"
    printf "R_t receipt, verifier pins H(R_t+1)\t%s\trefused\n" "$OLD_UNDER_NEW"
    printf "R_t+1 receipt, verifier pins H(R_t+1)\t%s\taccepted\n" "$NEW_UNDER_NEW"
    printf "R_t+1 receipt, verifier pins H(R_t)\t%s\trefused\n" "$NEW_UNDER_OLD"
    printf "\npack\trules\tsegments\ttotal_cycles\tprove_s\tverify_ms\tseal_bytes\n"
    for tag in rt rt1; do
        log="$WORK/$DEV.$tag.log"
        printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$tag" \
            "$(python3 -c "import json,sys;print(len(json.load(open(sys.argv[1]))['rules']))" "$([ $tag = rt ] && echo "$OLD" || echo "$NEW")")" \
            "$(grep -m1 '^segments' "$log" | awk '{print $2}')" \
            "$(grep -m1 '^cycles' "$log" | awk '{print $3}')" \
            "$(grep -m1 '^prove time' "$log" | awk '{print $3}')" \
            "$(grep -m1 '^verify time' "$log" | awk '{print $3}')" \
            "$(grep -m1 '^seal size' "$log" | awk '{print $3}')"
    done
} > "$TSV"
cat "$TSV"
