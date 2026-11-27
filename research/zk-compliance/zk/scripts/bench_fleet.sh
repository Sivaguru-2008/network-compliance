#!/usr/bin/env bash
# RQ4: fleet attestation security tests, leaf format v2 (Task 2).
#
# Three enrolled devices (bbrb, rozb, roza), proved by bench_fleet_scaling.sh
# (whose receipts this reuses), plus two adversarial member proofs made here:
#   * lax   -- roza's config, but its IMA log appraised against a *different*
#              golden policy (one extra allowed digest), i.e. H(P_golden) differs;
#   * rogue -- roza's config quoted by an AK that was never enrolled.
#
#   wsl -d Ubuntu -e bash .../bench_fleet.sh
#
# Writes results/rq4_fleet_tests.{tsv,json}. A REJECT that happens because a
# file is missing is reported as INCONCLUSIVE, never as a pass.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
Z="$here/zkaudit.sh"
EV="$here/../../nos/vm/bench_evidence.sh"
TOOLS="$here/../../nos/vm/ima_tools.py"
D="$(cd "$here/../../../.." && pwd)/dataset/real_world/cisco_ios"
OUT="$(cd "$here/../../results" && pwd)"
WORK="$HOME/zk-dev/fleet"
PO2="${PO2:-19}"
DEVICES="bbrb rozb roza"
REF="$HOME/nos/vm/reference"
cd "$WORK" || exit 1
LOG="$OUT/fleet_log.txt"
: > "$LOG"
say() { echo "=== $*" | tee -a "$LOG"; }

for name in $DEVICES; do
    [ -f "$name.thr.receipt" ] || { echo "missing $WORK/$name.thr.receipt -- run bench_fleet_scaling.sh first" >&2; exit 1; }
done

# -- the verifier's public statement --------------------------------------
keys=$(for name in $DEVICES; do python3 -c "import json;print(json.load(open('ev_$name/evidence.json'))['ak_key'])"; done | sort | tr '\n' ' ')
ROOT=$(bash "$Z" inventory-root $keys | awk '{print $1}')
GOLDEN=$(bash "$Z" golden-hash "$REF/golden.bin" | awk '{print $1}')
say "inventory root $ROOT over AKs of: $DEVICES"
say "golden policy  $GOLDEN"

# -- adversarial members ---------------------------------------------------
# (a) a laxer golden policy: the real one plus one more allowed digest.
python3 - "$TOOLS" "$REF/golden.bin" "$WORK/golden_lax.bin" <<'PY'
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("t", sys.argv[1]); t = importlib.util.module_from_spec(spec); spec.loader.exec_module(t)
g = t.decode_golden(open(sys.argv[2], "rb").read())
g["allowed"].append(os.urandom(32))
open(sys.argv[3], "wb").write(t.encode_golden(g["allowed"], g["mac_policy"], g["exporter"], g["reload"]))
PY
if [ ! -f lax.thr.receipt ] || [ lax.thr.receipt -ot "$WORK/golden_lax.bin" ]; then
    bash "$EV" roza "$D/roza_rtr.cfg" "$WORK/ev_lax" "$REF/ima.bin" "$WORK/golden_lax.bin" > /dev/null
    say "proving roza under the lax golden policy"
    bash "$Z" prove "$D/roza_rtr.cfg" --policy threshold:80:high --evidence "$WORK/ev_lax/evidence.json" \
        --po2 "$PO2" --receipt "$WORK/lax.thr.receipt" >> "$LOG" 2>&1
fi
# (b) an AK that is not in the inventory.
if [ ! -f rogue.thr.receipt ]; then
    bash "$EV" rogue "$D/roza_rtr.cfg" "$WORK/ev_rogue" > /dev/null
    say "proving roza's config under an unenrolled AK"
    bash "$Z" prove "$D/roza_rtr.cfg" --policy threshold:80:high --evidence "$WORK/ev_rogue/evidence.json" \
        --po2 "$PO2" --receipt "$WORK/rogue.thr.receipt" >> "$LOG" 2>&1
fi

# -- fleet proofs ------------------------------------------------------------
fleet() {  # name, receipts...
    local out="$1"; shift
    rm -f "$WORK/$out.receipt"
    bash "$Z" prove-fleet "$@" --fleet-policy count --max-age 86400 --po2 "$PO2" --receipt "$WORK/$out.receipt" \
        > "$WORK/$out.log" 2>&1
}
R() { echo "$WORK/$1.thr.receipt"; }
say "honest fleet";              fleet fleet_all "$(R bbrb)" "$(R rozb)" "$(R roza)"
say "omission (drop roza)";      fleet fleet_omit "$(R bbrb)" "$(R rozb)"
say "duplication (bbrb twice)";  fleet fleet_dup "$(R bbrb)" "$(R bbrb)" "$(R rozb)"
say "substitution (rogue AK)";   fleet fleet_rogue "$(R bbrb)" "$(R rozb)" "$(R rogue)"
say "mixed golden policy";       fleet fleet_lax "$(R bbrb)" "$(R rozb)" "$(R lax)"

# -- verdicts ---------------------------------------------------------------
TSV="$OUT/rq4_fleet_tests.tsv"
printf "case\tstage\texpected\tobserved\tresult\tdetail\n" > "$TSV"
record() { # case stage expected observed detail
    local result=PASS; [ "$3" = "$4" ] || result=FAIL
    [ "$4" = INCONCLUSIVE ] && result=INCONCLUSIVE
    printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$1" "$2" "$3" "$4" "$result" "$5" >> "$TSV"
}
verify() { # case expected receipt args...
    local case="$1" expected="$2" receipt="$3"; shift 3
    if [ ! -f "$receipt" ]; then record "$case" verify "$expected" INCONCLUSIVE "no receipt to verify"; return; fi
    local out; out=$(bash "$Z" verify-fleet "$receipt" "$@" 2>&1)
    if [ $? -eq 0 ]; then record "$case" verify "$expected" ACCEPT ""; else
        record "$case" verify "$expected" REJECT "$(echo "$out" | grep -m1 -o 'REJECT.*')"; fi
}
refused_by_prover() { # case log-name expected-message
    if [ -f "$WORK/$2.receipt" ]; then record "$1" prove REJECT ACCEPT "a fleet receipt was produced"
    elif grep -q "$3" "$WORK/$2.log"; then record "$1" prove REJECT REJECT "$3"
    else record "$1" prove REJECT INCONCLUSIVE "$(grep -m1 -iE 'error|panic' "$WORK/$2.log")"; fi
}
N=3
PIN=(--expect-inventory "$ROOT" --expect-devices "$N" --expect-golden "$GOLDEN" --expect-policy threshold:80:high)
verify "honest fleet, full public statement pinned" ACCEPT "$WORK/fleet_all.receipt" "${PIN[@]}"
verify "omission: fleet proof over 2 of 3 enrolled devices (T4)" REJECT "$WORK/fleet_omit.receipt" "${PIN[@]}"
refused_by_prover "duplication: one device's proof counted twice" fleet_dup "not in strictly ascending order"
verify "substitution: a member quoted by an unenrolled AK (Task 2b)" REJECT "$WORK/fleet_rogue.receipt" "${PIN[@]}"
refused_by_prover "mixed golden policy: one member under a different H(P_golden) (Task 2a)" fleet_lax \
    "appraised against a different golden policy"
verify "honest fleet, a different golden policy demanded" REJECT "$WORK/fleet_all.receipt" \
    --expect-golden "$(printf 'b%.0s' {1..64})"
verify "honest fleet, wrong rule pack demanded" REJECT "$WORK/fleet_all.receipt" --expect-rulepack "$(printf 'a%.0s' {1..64})"
verify "honest fleet, a weaker per-device policy demanded" REJECT "$WORK/fleet_all.receipt" --expect-policy "threshold:0:"

python3 - "$TSV" "$OUT/rq4_fleet_tests.json" <<'PY'
import csv, json, sys
rows = list(csv.DictReader(open(sys.argv[1]), delimiter="\t"))
json.dump({"public_statement": "(rho, k, H(R), H(P_golden), D, W)", "rows": rows,
           "passed": sum(r["result"] == "PASS" for r in rows), "total": len(rows)}, open(sys.argv[2], "w"), indent=1)
PY
say "RQ4 results"
column -t -s $'\t' "$TSV" | tee -a "$LOG"
