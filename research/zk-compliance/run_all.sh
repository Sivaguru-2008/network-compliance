#!/usr/bin/env bash
# Regenerate every result file, table, figure and measured number in the paper,
# then build the paper. This is the command Appendix B's runtime refers to.
#
#   wsl -d Ubuntu -e bash .../research/zk-compliance/run_all.sh
#
# Layout it expects (a clone of the repository with this directory inside):
#   <repo>/auditor, <repo>/dataset, <repo>/configs    the reference auditor and corpora
#   <repo>/research/zk-compliance                      this artifact
# Host prerequisites, reused rather than rebuilt (see ARTIFACT.md):
#   the RISC Zero toolchain (zk/scripts/setup_toolchain.sh); ~/nos/root with QEMU,
#   swtpm, tpm2-tools and FRRouting (nos/vm/fetch_qemu.sh, nos/nos.sh setup); the
#   Fedora Cloud 44 image in ~/nos/vm (checksum-verified); a Python with the
#   auditor's dependencies ($PY; defaults to the repository's Windows venv via
#   WSL interop); pdflatex + bibtex.
#
# Each step's wall-clock time goes to results/run_all_timing.json, which
# scripts/make_tables.py turns into the runtime sentence of Appendix B.
# CARGO_TARGET_DIR defaults to a fresh directory so the build is from scratch.
set -uo pipefail
R="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$R/../.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/zk-target-clean}"
PY="${PY:-$REPO/.venv/Scripts/python.exe}"
[ -x "$PY" ] || PY="$(cd "$REPO/../.." 2>/dev/null && pwd)/sih/.venv/Scripts/python.exe"
TIMING="$R/results/run_all_timing.jsonl"
LOG="$R/results/run_all.log"
mkdir -p "$R/results"
# RESUME=1 continues an interrupted run: a step already recorded with exit 0 is
# skipped and keeps its measured time; everything else runs again. RERUN names
# passed steps to redo anyway (ones that depend on a step being redone).
if [ "${RESUME:-0}" = 1 ]; then
    echo "=== resume $(date -Is) (rerun: ${RERUN:-none})" >> "$LOG"
else
    : > "$TIMING"
    : > "$LOG"
fi
failed=()

passed() {  # name -> true if a previous attempt of this run passed it
    case " ${RERUN:-} " in *" $1 "*) return 1 ;; esac
    grep -q "\"step\": \"$1\", \"seconds\": [0-9]*, \"exit\": 0}" "$TIMING" 2>/dev/null
}

# Windows Python needs Windows paths for its script arguments.
py() { local script="$1"; shift; "$PY" "$(wslpath -w "$script" 2>/dev/null || echo "$script")" "$@"; }

step() {  # name, command...
    local name="$1"; shift
    local start rc
    if passed "$name"; then echo "=== $name: passed in an earlier attempt, skipped" | tee -a "$LOG"; return; fi
    start=$(date +%s)
    echo "=== [$(date +%H:%M:%S)] $name" | tee -a "$LOG"
    "$@" >> "$LOG" 2>&1
    rc=$?
    printf '{"step": "%s", "seconds": %d, "exit": %d}\n' "$name" "$(( $(date +%s) - start ))" "$rc" >> "$TIMING"
    [ $rc -eq 0 ] || { failed+=("$name"); echo "    FAILED (exit $rc; see results/run_all.log)" | tee -a "$LOG"; }
}

for f in "$R"/zk/scripts/*.sh "$R"/nos/*.sh "$R"/nos/vm/*.sh "$R"/nos/vm/*.py "$R"/nos/vm/device/* \
         "$R"/nos/vm/cloud-init/user-data "$R"/tests/attacks/*.sh "$R"/scripts/*.sh; do
    # Text files only: a CRLF strip corrupts binaries (it once did: DECISIONS.md D13).
    [ -f "$f" ] && grep -Iq . "$f" && sed -i 's/\r$//' "$f"
done

step build             bash "$R/zk/scripts/cargo.sh" build --release -p zkaudit-host
# -- the device testbed and attestation -------------------------------------
step vm_create         bash "$R/nos/vm/vm.sh" create
step vm_provision      bash "$R/nos/vm/provision.sh"
step vm_reference      bash "$R/nos/vm/attest.sh" reference
step e2e_attestation   env RUNS=3 bash "$R/nos/vm/e2e.sh"
step attacks           bash "$R/tests/attacks/run_attacks.sh"
step vm_stop           bash "$R/nos/vm/vm.sh" stop
step verifier_checks   bash "$R/tests/attacks/verifier_checks.sh"
# -- correctness ---------------------------------------------------------------
step suite             bash "$R/scripts/run_suite.sh"
step mutation_ios      py "$R/analysis/mutation_test.py" --platform cisco_ios
step mutation_junos    py "$R/analysis/mutation_test.py" --platform juniper_junos
step oracle            py "$R/analysis/batfish_oracle.py"
step oracle_logging    py "$R/analysis/logging_oracle_check.py"
step probes            bash "$R/nos/probe.sh"
step probes_join       py "$R/analysis/device_probe.py"
# -- leakage ---------------------------------------------------------------------
step leakage           py "$R/analysis/leakage.py"
step leakage_priors    py "$R/analysis/leakage_priors.py"
step leakage_sequence  py "$R/analysis/leakage_sequence.py"
# -- rule packs --------------------------------------------------------------------
step expanded_eval     py "$R/analysis/eval_expanded_controls.py"
step expanded_cycles   bash "$R/zk/scripts/bench_expanded_pack.sh"
step second_pack       bash "$R/zk/scripts/bench_second_pack.sh"
step pack_evolution    py "$R/analysis/rulepack_evolution.py"
step pack_reproving    bash "$R/zk/scripts/bench_rulepack_evolution.sh"
# -- cost ------------------------------------------------------------------------------
step table6            bash "$R/zk/scripts/bench_table6.sh"
step native            bash "$R/zk/scripts/bench_native.sh"
step fleet_scaling     bash "$R/zk/scripts/bench_fleet_scaling.sh"
step fleet_tests       bash "$R/zk/scripts/bench_fleet.sh"

python3 - "$TIMING" "$R/results/run_all_timing.json" <<'PY'
import json, sys
attempts = [json.loads(l) for l in open(sys.argv[1])]
final = {}
for r in attempts:          # the last attempt of each step is the one that counts
    final[r["step"]] = r
rows = list(final.values())
json.dump({"steps": rows, "total_seconds": sum(r["seconds"] for r in rows),
           "failed": [r["step"] for r in rows if r["exit"]],
           "earlier_attempts": [r for r in attempts if final[r["step"]] is not r],
           "note": "total = sum of each step's final attempt; interrupted or failed earlier attempts are listed, not counted"},
          open(sys.argv[2], "w"), indent=1)
PY
step tables            python3 "$R/scripts/make_tables.py"
step paper             bash "$R/paper/build.sh"

if [ ${#failed[@]} -gt 0 ]; then
    echo "FAILED steps: ${failed[*]}" | tee -a "$LOG"
    exit 1
fi
echo "all steps passed; timings in results/run_all_timing.json" | tee -a "$LOG"
