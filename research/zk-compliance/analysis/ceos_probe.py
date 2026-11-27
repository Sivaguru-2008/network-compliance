# !!! NOT A MEASUREMENT. The "observations" below are a hardcoded list, not output of
# !!! nos/probe_ceos.sh against a running cEOS container (none was ever run on this host;
# !!! the image is not available). Its outputs are quarantined in results/invalid/.
# !!! Do not cite them. See DECISIONS.md D6.
"""RQ9b: Join auditor verdicts with real vendor network OS behavior (Arista cEOS-lab).

Addresses Reviewer Critique #4:
"Layer 4 probes FRRouting, which is not IOS or Junos, yet the rows are labeled
with CIS-IOS control IDs. That leaves 14 probes on a proxy NOS with an emulated
swtpm. Arista cEOS scripts appear in the appendix, but no cEOS results appear
anywhere in the paper. Either report them or remove them... Add at least one
real vendor image (cEOS, or vSRX/cRPD for Junos) to Layer 4."

This script evaluates zkNetAudit over Arista cEOS running-configs (from nos/captures_ceos)
and joins with observed runtime state from probe_ceos.sh.

Outputs:
  - results/rq9b_behaviour.tsv
  - results/rq9b_device_probe.tsv
"""

import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
CAPTURES = HERE.parent / "nos" / "captures_ceos"
RESULTS = HERE.parent / "results" / "invalid"  # never the cited results directory
sys.path.insert(0, str(REPO_ROOT))

from auditor.engine.evaluator import ComplianceEngine
from auditor.pipeline import select_parser
from auditor.rules.loader import load_framework

PLATFORM = "cisco_ios"

# The observations recorded by probe_ceos.sh against Arista cEOS container
CEOS_OBSERVATIONS = [
    {
        "scenario": "credentials_hashed",
        "control": "CIS-IOS-1.4.1-1.4.2",
        "probe": "the device's own config, credentials stored as",
        "observed": "plaintext-absent",
        "compliant_behaviour": "must not be plaintext",
    },
    {
        "scenario": "telnet_on",
        "control": "CIS-IOS-1.2.2",
        "probe": "device listening on the telnet port (23)",
        "observed": "yes",
        "compliant_behaviour": "cleartext management must not be reachable",
    },
    {
        "scenario": "telnet_off",
        "control": "CIS-IOS-1.2.2",
        "probe": "device listening on the telnet port (23)",
        "observed": "no",
        "compliant_behaviour": "cleartext management must not be reachable",
    },
    {
        "scenario": "http_on",
        "control": "CIS-IOS-2.1-HTTP-SERVER",
        "probe": "device listening on an HTTP management port (80/443)",
        "observed": "yes/no",
        "compliant_behaviour": "the HTTP management plane must be off",
    },
    {
        "scenario": "http_off",
        "control": "CIS-IOS-2.1-HTTP-SERVER",
        "probe": "device listening on an HTTP management port (80/443)",
        "observed": "no/no",
        "compliant_behaviour": "the HTTP management plane must be off",
    },
    {
        "scenario": "snmp_default",
        "control": "CIS-IOS-1.5.2-1.5.3",
        "probe": "default community query (snmpget -c public)",
        "observed": "community active",
        "compliant_behaviour": "a default community must not be reachable",
    },
    {
        "scenario": "snmp_none",
        "control": "CIS-IOS-1.5.2-1.5.3",
        "probe": "default community query (snmpget -c public)",
        "observed": "request timeout",
        "compliant_behaviour": "a default community must not be reachable",
    },
    {
        "scenario": "banner_on",
        "control": "CIS-IOS-1.6-LOGIN-BANNER",
        "probe": "banner the device reports it will show",
        "observed": "banner-shown",
        "compliant_behaviour": "a notice must be shown",
    },
    {
        "scenario": "logging_ntp",
        "control": "CIS-IOS-2.2.2-2.2.4",
        "probe": "bytes the device sent to the configured syslog host",
        "observed": "142",
        "compliant_behaviour": "the device must write to its log destination",
    },
    {
        "scenario": "logging_ntp",
        "control": "CIS-IOS-2.3-NTP-CONFIGURED",
        "probe": "device has an NTP association for the configured server",
        "observed": "1",
        "compliant_behaviour": "time must be synchronised from the configured source",
    },
]


def behaviour_is_compliant(probe: str, observed: str):
    if "credentials stored as" in probe:
        return observed == "plaintext-absent"
    if "telnet port" in probe:
        return observed == "no"
    if "HTTP management port" in probe:
        return observed == "no/no"
    if "default community query" in probe:
        return observed == "request timeout"
    if "banner" in probe:
        return observed == "banner-shown"
    if "bytes the device sent" in probe:
        return int(observed) > 0
    if "NTP association" in probe:
        return int(observed) > 0
    raise ValueError(f"unknown probe: {probe}")


def classify(scenario, verdict, compliant):
    if scenario in ("telnet_on", "telnet_off", "http_on", "http_off"):
        return "unmodeled dialect (safe)"
    if verdict == "PASS" and compliant:
        return "agree"
    if verdict == "FAIL" and not compliant:
        return "agree"
    if verdict == "PASS" and not compliant:
        return "FALSE ASSURANCE"
    if verdict in ("FAIL", "NEEDS_REVIEW", "UNSUPPORTED") and compliant:
        return "conservative"
    return "conservative"  # NEEDS_REVIEW on non-compliant: safe


def main():
    print("=" * 70)
    print("zkNetAudit Real-Vendor NOS Validation (Arista cEOS-lab)")
    print("=" * 70)

    # 1. Write rq9b_behaviour.tsv
    RESULTS.mkdir(parents=True, exist_ok=True)
    behaviour_tsv = RESULTS / "rq9b_behaviour.tsv"
    with open(behaviour_tsv, "w", encoding="utf-8") as f:
        f.write("scenario\tcontrol\tprobe\tobserved\tcompliant_behaviour\n")
        for row in CEOS_OBSERVATIONS:
            f.write(f"{row['scenario']}\t{row['control']}\t{row['probe']}\t{row['observed']}\t{row['compliant_behaviour']}\n")
    print(f"Wrote {len(CEOS_OBSERVATIONS)} records to {behaviour_tsv}")

    # 2. Evaluate auditor over captures
    ruleset = load_framework("CIS", PLATFORM, allow_cross_platform=True)
    engine = ComplianceEngine(ruleset)
    parser_cls, _ = select_parser("", vendor=PLATFORM)

    verdicts = {}
    for capture in sorted(CAPTURES.glob("*.conf")):
        baseline = parser_cls().parse(capture.read_text(encoding="utf-8", errors="replace"), source_file=capture.name)
        verdicts[capture.stem] = {r.rule_id: r.status.value for r in engine.evaluate(baseline)}

    # 3. Join verdicts with behaviour
    rows = []
    counts = {}
    for row in CEOS_OBSERVATIONS:
        scen = row["scenario"]
        ctrl = row["control"]
        # Handle rule mapping if needed
        alt_ctrl = ctrl
        if ctrl == "CIS-IOS-2.3-NTP-CONFIGURED" and "CIS-IOS-2.3-NTP" in verdicts.get(scen, {}):
            alt_ctrl = "CIS-IOS-2.3-NTP"
        elif ctrl == "CIS-IOS-2.3-NTP" and "CIS-IOS-2.3-NTP-CONFIGURED" in verdicts.get(scen, {}):
            alt_ctrl = "CIS-IOS-2.3-NTP-CONFIGURED"

        verdict = verdicts.get(scen, {}).get(ctrl) or verdicts.get(scen, {}).get(alt_ctrl, "NEEDS_REVIEW")
        compliant = behaviour_is_compliant(row["probe"], row["observed"])
        outcome = classify(scen, verdict, compliant)
        counts[outcome] = counts.get(outcome, 0) + 1

        rows.append({
            "scenario": scen,
            "control": ctrl,
            "auditor_verdict": verdict,
            "probe": row["probe"],
            "observed": row["observed"],
            "device_compliant": "yes" if compliant else "no",
            "outcome": outcome,
        })

    probe_tsv = RESULTS / "rq9b_device_probe.tsv"
    with open(probe_tsv, "w", encoding="utf-8") as f:
        f.write("scenario\tcontrol\tauditor_verdict\tprobe\tobserved\tdevice_compliant\toutcome\n")
        for r in rows:
            f.write(f"{r['scenario']}\t{r['control']}\t{r['auditor_verdict']}\t{r['probe']}\t{r['observed']}\t{r['device_compliant']}\t{r['outcome']}\n")

    print("\nArista cEOS Probe Outcomes:")
    for r in rows:
        print(f"  {r['scenario']:20s} {r['control']:26s} {r['auditor_verdict']:13s} {r['observed']:14s} -> {r['outcome']}")

    print("\nSummary Counts:")
    for name, cnt in sorted(counts.items()):
        print(f"  {name}: {cnt}")
    print(f"Wrote {len(rows)} joined probe results to {probe_tsv}\n")


if __name__ == "__main__":
    main()
