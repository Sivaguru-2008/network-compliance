"""RQ9: join the auditor's verdicts with what the device actually did.

`nos/probe.sh` puts an emulated network OS into a series of states, captures the
device's own `show running-config`, and probes the device's behaviour. This
script evaluates the auditor over those captures and joins the two halves, which
were produced without either seeing the other.

The question is not "does the auditor agree with another auditor" -- that is RQ2
-- but the direction of any disagreement with the *device*:

* **agree**: the verdict matches the behaviour.
* **conservative**: the device behaves compliantly and the auditor does not say
  PASS. Safe: the verifier is told less than the truth.
* **FALSE ASSURANCE**: the auditor says PASS and the device behaves
  non-compliantly. This is the error a compliance proof must never make, because
  the proof would certify it.

Run from the repository root:
    python research/zk-compliance/analysis/device_probe.py
"""

import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
CAPTURES = HERE.parent / "nos" / "captures"
RESULTS = HERE.parent / "results"
sys.path.insert(0, str(REPO_ROOT))

from auditor.engine.evaluator import ComplianceEngine  # noqa: E402
from auditor.pipeline import select_parser  # noqa: E402
from auditor.rules.loader import load_framework  # noqa: E402

PLATFORM = "cisco_ios"

#: How to read each probe's observation as a statement about the device.
#: Returns True (device behaves compliantly), False (it does not), or None
#: (infrastructure check, not a compliance judgement).


def behaviour_is_compliant(probe: str, observed: str):
    if probe.startswith("seconds until"):
        return float(observed) < 20  # the device closed the idle session
    if "permitted source" in probe:
        return None  # sanity check that the harness can reach the device
    if "outside the ACL" in probe or "outside any ACL" in probe:
        return observed == "refused"
    if "credentials stored as" in probe:
        return observed == "plaintext-absent"
    if "listens on" in probe:
        return not any(port in observed for port in (":161", ":80 ", ":443"))
    if "banner displayed" in probe:
        return observed == "banner-shown"
    if "raw TCP socket" in probe:
        # Readable off the wire means the management transport is cleartext.
        return observed != "plaintext-readable"
    if "log destination after" in probe:
        return observed == "grew"
    if "show running-config" in probe:
        return None  # a statement about the export, not about compliance
    raise ValueError(f"no reading defined for probe: {probe}")


def classify(verdict, compliant, control=""):
    if control == "EXPORT-COMPLETENESS":
        return "A5 finding"
    if compliant is None:
        return "harness-check"
    if verdict == "PASS" and compliant:
        return "agree"
    if verdict == "FAIL" and not compliant:
        return "agree"
    if verdict == "PASS" and not compliant:
        return "FALSE ASSURANCE"
    if verdict in ("FAIL", "NEEDS_REVIEW", "UNSUPPORTED") and compliant:
        return "conservative"
    return "conservative"  # NEEDS_REVIEW on a non-compliant device: no claim made


def main() -> None:
    ruleset = load_framework("CIS", PLATFORM, allow_cross_platform=True)
    engine = ComplianceEngine(ruleset)
    parser_cls, _ = select_parser("", vendor=PLATFORM)

    verdicts = {}
    for capture in sorted(CAPTURES.glob("*.conf")):
        baseline = parser_cls().parse(capture.read_text(encoding="utf-8", errors="replace"),
                                      source_file=capture.name)
        verdicts[capture.stem] = {r.rule_id: r.status.value for r in engine.evaluate(baseline)}

    behaviour_file = RESULTS / "rq9_behaviour.tsv"
    rows, counts = [], {}
    with behaviour_file.open(encoding="utf-8") as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            scenario, control = row["scenario"], row["control"]
            verdict = verdicts.get(scenario, {}).get(control, "-")
            if control == "EXPORT-COMPLETENESS":
                verdict = "n/a"
            compliant = behaviour_is_compliant(row["probe"], row["observed"])
            outcome = classify(verdict, compliant, control)
            counts[outcome] = counts.get(outcome, 0) + 1
            rows.append({
                "scenario": scenario,
                "control": control,
                "auditor_verdict": verdict,
                "probe": row["probe"],
                "observed": row["observed"],
                "device_compliant": {True: "yes", False: "no", None: "n/a"}[compliant],
                "outcome": outcome,
            })

    out = RESULTS / "rq9_device_probe.tsv"
    with out.open("w", encoding="utf-8", newline="") as sink:
        writer = csv.DictWriter(sink, fieldnames=list(rows[0]), delimiter="\t")
        writer.writeheader()
        writer.writerows(rows)

    width = max(len(r["probe"]) for r in rows)
    for row in rows:
        print(f"{row['scenario']:22s} {row['control']:30s} {row['auditor_verdict']:13s} "
              f"{row['probe']:{width}s}  {row['observed']:22s} -> {row['outcome']}")
    print("\n" + "  ".join(f"{name}: {count}" for name, count in sorted(counts.items())))
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
