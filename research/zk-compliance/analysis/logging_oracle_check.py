"""Does an AST query share the auditor's `logging event link-status` mistake?

The paper used to claim, without a script behind it, that a "standard AST regex"
(`^logging [a-zA-Z0-9.-]+`) makes the same false-PASS mistake as the pre-fix
auditor. This checks the claim, and checks what the oracle actually used in the
481-verdict evaluation (analysis/batfish_oracle.py) does on the same inputs:

  1. a config whose only `logging` line is the interface-level
     `logging event link-status` (no syslog host): does each query call it a
     syslog host (a false PASS)?
  2. the same line at the top level, to see whether the answer depends only on
     indentation;
  3. over the 37 oracle configs, the logging-control verdicts of the oracle and
     of zkNetAudit side by side.

Writes results/logging_oracle_check.json.
    python research/zk-compliance/analysis/logging_oracle_check.py
"""
import csv
import json
from pathlib import Path

from ciscoconfparse2 import CiscoConfParse

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parent / "results"
PAPER_REGEX = r"^logging [a-zA-Z0-9.-]+"
ORACLE_REGEX = r"^logging (?:host\s+)?(?:\d+\.\d+\.\d+\.\d+|[a-zA-Z0-9.-]+)"   # batfish_oracle.py, control 8

NESTED = ["hostname r1", "interface GigabitEthernet0/0", " logging event link-status", "!"]
TOP = ["hostname r1", "logging event link-status", "!"]
BUFFERED = ["hostname r1", "logging buffered 4096", "!"]


def hits(lines, regex):
    return [o.text for o in CiscoConfParse(lines, syntax="ios").find_objects(regex)]


def main():
    cases = {}
    for label, lines in (("interface-level logging event link-status", NESTED),
                         ("top-level logging event link-status", TOP),
                         ("logging buffered only (no remote host)", BUFFERED)):
        cases[label] = {name: hits(lines, rx) for name, rx in (("paper_regex", PAPER_REGEX), ("oracle_regex", ORACLE_REGEX))}

    rows = list(csv.DictReader(open(RESULTS / "rq14_batfish_oracle.tsv", encoding="utf-8"), delimiter="\t"))
    logging = [r for r in rows if r["control"] == "CIS-IOS-2.2.2-2.2.4"]
    pairs = {}
    for r in logging:
        key = f"zk={r['zknetaudit_verdict']} oracle={r['batfish_oracle_verdict']}"
        pairs[key] = pairs.get(key, 0) + 1
    out = {
        "claim_checked": "an AST regex matches `logging event link-status` as a remote syslog host",
        "cases": {k: {q: {"matches": v, "calls_it_a_host": bool(v)} for q, v in d.items()} for k, d in cases.items()},
        "oracle_logging_control_verdicts": pairs,
        "note": "CiscoConfParse2 matches ^ against the line text including indentation, so an interface-level line "
                "never matches a ^logging query; only a top-level line can.",
    }
    (RESULTS / "logging_oracle_check.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
