#!/usr/bin/env bash
# RQ6 (rule-pack scale): guest cycles with the 13-control CIS pack vs. the
# 35-control expanded pack, on the same 26 configs eval_expanded_controls.py
# uses (16 Stanford + the first 10 Batfish example-network fixtures). Executo
# only: cycle counts are deterministic, so no proving is needed.
#
# Replaces the hardcoded "+1.2%" estimate that eval_expanded_controls.py used
# to write. Writes results/rq15_expanded_cycles.json.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
R="$(cd "$here/../.." && pwd)"
Z="$here/zkaudit.sh"
WORK="$HOME/zk-dev/expanded"
mkdir -p "$WORK"
REPO="$(cd "$R/../.." && pwd)"
files=( "$REPO"/dataset/real_world/cisco_ios/*.cfg )
while IFS= read -r f; do files+=("$f"); done < <(ls "$REPO"/configs/cisco_ios/batfish_batfish__networks__example__live__configs__*.cfg | sort | head -10)
for pack in rulepack_cis_cisco_ios rulepack_cis_expanded_35; do
    bash "$Z" execute "${files[@]}" --rulepack "$R/reference/$pack.json" --policy full > "$WORK/$pack.tsv" 2> "$WORK/$pack.err" \
        || { echo "execute failed for $pack:"; tail -5 "$WORK/$pack.err"; }
done
python3 - "$WORK" "$R/results/rq15_expanded_cycles.json" <<'PY'
import csv, json, pathlib, statistics, sys
work, out = pathlib.Path(sys.argv[1]), sys.argv[2]
def load(name):
    p = work / f"{name}.tsv"
    rows = list(csv.DictReader(open(p), delimiter="\t")) if p.exists() and p.stat().st_size else []
    return {r["file"]: r for r in rows}
base, exp = load("rulepack_cis_cisco_ios"), load("rulepack_cis_expanded_35")
common = sorted(set(base) & set(exp))
per = [(int(exp[f]["cycles"]) - int(base[f]["cycles"])) / int(base[f]["cycles"]) for f in common]
res = {
    "configs": len(common),
    "base_pack": "rulepack_cis_cisco_ios.json", "expanded_pack": "rulepack_cis_expanded_35.json",
    "base_cycles_total": sum(int(base[f]["cycles"]) for f in common),
    "expanded_cycles_total": sum(int(exp[f]["cycles"]) for f in common),
    "relative_increase_mean_pct": 100 * statistics.mean(per) if per else None,
    "relative_increase_max_pct": 100 * max(per) if per else None,
    "relative_increase_total_pct": (100 * (sum(int(exp[f]["cycles"]) for f in common)
                                     / sum(int(base[f]["cycles"]) for f in common) - 1)) if common else None,
    "evaluate_phase_base": sum(int(base[f]["evaluate"]) for f in common),
    "evaluate_phase_expanded": sum(int(exp[f]["evaluate"]) for f in common),
}
json.dump(res, open(out, "w"), indent=1)
print(json.dumps(res, indent=1))
PY
