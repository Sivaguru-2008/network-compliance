#!/usr/bin/env bash
# RQ12 (second rule pack): guest cycles under the CIS pack and the stricte
# STIG-style pack, for the smallest and largest production IOS configs.
# Executor only (cycles are deterministic). Verdict agreement over all configs
# comes from scripts/run_suite.sh (difftest cis_ios / stig_ios).
#
# Writes results/rq12_second_pack_cycles.json.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
R="$(cd "$here/../.." && pwd)"
Z="$here/zkaudit.sh"
D="$(cd "$here/../../../.." && pwd)/dataset/real_world/cisco_ios"
WORK="$HOME/zk-dev/second_pack"
mkdir -p "$WORK"
for pack in rulepack_cis_cisco_ios rulepack_stig_cisco_ios; do
    bash "$Z" execute "$D/bbrb_rtr.cfg" "$D/yoza_rtr.cfg" --rulepack "$R/reference/$pack.json" --policy full \
        > "$WORK/$pack.tsv" 2> "$WORK/$pack.err" || tail -3 "$WORK/$pack.err"
done
python3 - "$WORK" "$R/results/rq12_second_pack_cycles.json" <<'PY'
import csv, json, pathlib, sys
work = pathlib.Path(sys.argv[1])
out = {}
for pack in ("rulepack_cis_cisco_ios", "rulepack_stig_cisco_ios"):
    rows = list(csv.DictReader(open(work / f"{pack}.tsv"), delimiter="\t"))
    out[pack] = {pathlib.Path(r["file"]).name.split("_")[0]: int(r["cycles"]) for r in rows}
json.dump(out, open(sys.argv[2], "w"), indent=1)
print(json.dumps(out, indent=1))
PY
