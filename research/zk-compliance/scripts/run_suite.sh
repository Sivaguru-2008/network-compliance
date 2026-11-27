#!/usr/bin/env bash
# The test suite that must pass after every guest change (CLAUDE.md hard rule 5),
# minus the parts that need the device VM (tests/attacks/run_attacks.sh) or the
# Python auditor on Windows (analysis/mutation_test.py).
#
#   1. zkaudit-core unit tests (parsers, Kleene evaluator, statement, TPM quote
#      parsing, IMA replay/appraisal, fleet);
#   2. the Task 1 acceptance test against the VM's real quote and IMA log;
#   3. difftest: port fidelity against every exported oracle, 100% required.
#
#   wsl -d Ubuntu -e bash .../scripts/run_suite.sh
#
# Writes results/difftest/*.json and results/suite.json.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
R="$(cd "$here/.." && pwd)"
REPO="$(cd "$R/../.." && pwd)"
C="$R/zk/scripts/cargo.sh"
OUT="$R/results/difftest"
mkdir -p "$OUT"
status=0

bash "$C" test --release -p zkaudit-core 2>&1 | tee "$OUT/cargo_test.txt" | grep -E "^test result|FAILED|panicked" || true
grep -q "FAILED\|error\[" "$OUT/cargo_test.txt" && status=1

run() {  # name, reference file, rulepack file
    bash "$C" run --release -q -p zkaudit-core --example difftest -- "$REPO" --show 5 \
        --reference "$2" --rulepack "$3" --json "$OUT/$1.json" > "$OUT/$1.txt" 2>&1 || status=1
    grep -E "^TOTAL" "$OUT/$1.txt" | sed "s/^/$1: /"
}
run cis_ios            reference_cisco_ios.jsonl                rulepack_cis_cisco_ios.json
run cis_ios_fuzz       reference_fuzz.jsonl                     rulepack_cis_cisco_ios.json
run cis_ios_mutants    reference_mutants_cisco_ios.jsonl        rulepack_cis_cisco_ios.json
run cis_junos          reference_juniper_junos.jsonl            rulepack_cis_juniper_junos.json
run cis_junos_fuzz     reference_fuzz_juniper_junos.jsonl       rulepack_cis_juniper_junos.json
run cis_junos_mutants  reference_mutants_juniper_junos.jsonl    rulepack_cis_juniper_junos.json
run stig_ios           reference_stig_cisco_ios.jsonl           rulepack_stig_cisco_ios.json

python3 - "$OUT" "$R/results/suite.json" "$status" <<'PY'
import json, pathlib, re, sys
out, dest, status = pathlib.Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
tests = open(out / "cargo_test.txt").read()
passed = sum(int(n) for n in re.findall(r"test result: ok\. (\d+) passed", tests))
failed = sum(int(n) for n in re.findall(r"(\d+) failed", tests))
diffs = {p.stem: json.load(open(p)) for p in sorted(out.glob("*.json"))}
fidelity_ok = all(d["total"]["verdicts"] == d["total"]["verdicts_agree"] and d["total"]["errors_disagree"] == 0
                  and d["total"]["fields"] == d["total"]["fields_agree"] and d["total"]["line_diffs"] == 0
                  for d in diffs.values())
json.dump({"cargo_tests_passed": passed, "cargo_tests_failed": failed, "difftest_100_percent": fidelity_ok,
           "difftest": {k: d["total"] for k, d in diffs.items()}}, open(dest, "w"), indent=1)
print(f"cargo tests: {passed} passed, {failed} failed; difftest 100%: {fidelity_ok}")
sys.exit(0 if status == 0 and failed == 0 and fidelity_ok else 1)
PY
