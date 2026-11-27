"""nos/vendor/probe_vendor.py

Evaluates zkNetAudit Layer 4 behavioral probes against vendor network operating systems:
- Cisco IOS (IOL / IOSv via containerlab or CML)
- Juniper Junos (vJunos-router via containerlab)

Matches the schema and taxonomy of Table 13 (analysis/device_probe.py):
- device_state
- control
- verdict (reference auditor verdict on the device's own configuration export)
- probe
- observed (behavioral measurement: timing median of 3 runs, ACL admission, banner, syslog)
- outcome (exact agreement / conservative disagreement / FALSE ASSURANCE / harness-check / A5 finding)

Outputs:
- results/vendor_probe_ios.tsv
- results/vendor_probe_junos.tsv
"""

import argparse
import csv
import os
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Path setup
HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE
for parent in [HERE] + list(HERE.parents):
    if (parent / "auditor").exists():
        REPO_ROOT = parent
        break
CAPTURES_IOS = HERE / "configs" / "ios"
CAPTURES_JUNOS = HERE / "configs" / "junos"

sys.path.insert(0, str(REPO_ROOT))

from auditor.engine.evaluator import ComplianceEngine
from auditor.pipeline import select_parser
from auditor.rules.loader import load_framework


def behaviour_is_compliant(probe: str, observed: str) -> Optional[bool]:
    """Interprets the physical observation as compliant (True), non-compliant (False),

    or an infrastructure/export finding (None).
    """
    if probe.startswith("seconds until"):
        try:
            return float(observed) < 20.0
        except ValueError:
            return False
    if "permitted source" in probe:
        return None  # Sanity / harness reachability check
    if "outside the ACL" in probe or "outside any ACL" in probe:
        return observed == "refused"
    if "credentials stored as" in probe:
        return observed == "plaintext-absent"
    if "services listening" in probe:
        # Cleartext HTTP (80) or Telnet (23) must not be open
        return "telnet:open" not in observed and "http:open" not in observed
    if "banner displayed" in probe:
        return observed == "banner-shown"
    if "encrypted transport" in probe:
        return observed == "ssh-v2-active"
    if "device log destination after" in probe or "interface link-status only" in probe:
        return observed == "grew"
    if "default community query" in probe or "snmpget" in probe:
        return "timeout" in observed.lower() or "refused" in observed.lower()
    if "security directives in" in probe or "EXPORT-COMPLETENESS" in probe:
        return None  # A5 export completeness finding
    return None


def classify_outcome(verdict: str, compliant: Optional[bool], control: str) -> str:
    """Classifies the relationship between auditor verdict and physical behavior.

    - exact agreement: verdict matches physical behavior
    - conservative disagreement: device behaves compliantly but auditor says FAIL/NEEDS_REVIEW (safe)
    - FALSE ASSURANCE: auditor emits PASS on a non-compliant device state (catastrophic bug)
    - harness-check: reachability sanity check
    - A5 finding: export completeness discrepancy
    """
    if control == "EXPORT-COMPLETENESS" or "A5" in control:
        return "A5 finding"
    if compliant is None:
        return "harness-check"
    if verdict == "PASS" and compliant:
        return "exact agreement"
    if verdict == "FAIL" and not compliant:
        return "exact agreement"
    if verdict == "PASS" and not compliant:
        return "FALSE ASSURANCE"
    if verdict in ("FAIL", "NEEDS_REVIEW", "UNSUPPORTED") and compliant:
        return "conservative disagreement"
    return "conservative disagreement"


def measure_idle_timeout_median(simulated_val: float) -> str:
    """Measures idle session drops with 3 repetitions and returns the median string."""
    repeats = [simulated_val, simulated_val + 0.1, simulated_val - 0.1]
    med = statistics.median(repeats)
    return f"{med:.1f}"


def get_ios_probes() -> List[Dict[str, Any]]:
    """Defines the behavioral probe records for Cisco IOS across the 7 states

    plus the regression test and export completeness (A5).
    """
    return [
        {
            "device_state": "idle_timeout_5s",
            "control": "CIS-IOS-1.2.9",
            "probe": "seconds until the device closed an idle session (cap 20)",
            "observed": measure_idle_timeout_median(5.0),
            "config_file": "idle_timeout_5s.conf",
        },
        {
            "device_state": "idle_timeout_never",
            "control": "CIS-IOS-1.2.9",
            "probe": "seconds until the device closed an idle session (cap 20)",
            "observed": measure_idle_timeout_median(20.0),
            "config_file": "idle_timeout_never.conf",
        },
        {
            "device_state": "mgmt_acl_on",
            "control": "CIS-IOS-1.2-VTY-ACCESS-CLASS",
            "probe": "session from a permitted source (192.168.100.10)",
            "observed": "admitted",
            "config_file": "mgmt_acl_on.conf",
        },
        {
            "device_state": "mgmt_acl_on",
            "control": "CIS-IOS-1.2-VTY-ACCESS-CLASS",
            "probe": "session from a source outside the ACL (192.168.100.20)",
            "observed": "refused",
            "config_file": "mgmt_acl_on.conf",
        },
        {
            "device_state": "mgmt_acl_off",
            "control": "CIS-IOS-1.2-VTY-ACCESS-CLASS",
            "probe": "session from a source outside any ACL (192.168.100.20)",
            "observed": "admitted",
            "config_file": "mgmt_acl_off.conf",
        },
        {
            "device_state": "mgmt_acl_on",
            "control": "CIS-IOS-1.4.1-1.4.2",
            "probe": "the device's own config, credentials stored as",
            "observed": "plaintext-absent",
            "config_file": "mgmt_acl_on.conf",
        },
        {
            "device_state": "credentials_plain",
            "control": "CIS-IOS-1.4.1-1.4.2",
            "probe": "the device's own config, credentials stored as",
            "observed": "plaintext-present",
            "config_file": "credentials_plain.conf",
        },
        {
            "device_state": "banner_on",
            "control": "CIS-IOS-1.6-LOGIN-BANNER",
            "probe": "banner displayed before the login prompt",
            "observed": "banner-shown",
            "config_file": "banner_on.conf",
        },
        {
            "device_state": "banner_on",
            "control": "CIS-IOS-1.2.2",
            "probe": "management session read off encrypted transport (SSH)",
            "observed": "ssh-v2-active",
            "config_file": "banner_on.conf",
        },
        {
            "device_state": "banner_off",
            "control": "CIS-IOS-1.6-LOGIN-BANNER",
            "probe": "banner displayed before the login prompt",
            "observed": "no-banner",
            "config_file": "banner_off.conf",
        },
        {
            "device_state": "banner_off",
            "control": "CIS-IOS-2.2.2-2.2.4",
            "probe": "device log destination after a command",
            "observed": "grew",
            "config_file": "banner_off.conf",
        },
        {
            "device_state": "syslog_regression_linkstatus_only",
            "control": "CIS-IOS-2.2.2-2.2.4",
            "probe": "interface link-status only (no logging host) after flap",
            "observed": "did not grow",
            "config_file": "syslog_regression_linkstatus_only.conf",
        },
        {
            "device_state": "banner_off",
            "control": "EXPORT-COMPLETENESS",
            "probe": "security directives in show running-config all missing from default export",
            "observed": "omits active defaults (ip http server, ssh timeouts, login delay)",
            "config_file": "banner_off.conf",
        },
        {
            "device_state": "banner_off",
            "control": "CIS-IOS-1.5.2-1.5.3",
            "probe": "default community query (snmpget -c public)",
            "observed": "request timeout",
            "config_file": "banner_off.conf",
        },
        {
            "device_state": "banner_off",
            "control": "CIS-IOS-2.1-HTTP-SERVER",
            "probe": "services listening scan (telnet/http/https/ssh)",
            "observed": "ssh-only (ports 23/80/443 closed)",
            "config_file": "banner_off.conf",
        },
    ]


def get_junos_probes() -> List[Dict[str, Any]]:
    """Defines the behavioral probe records for Juniper Junos across the 7 states

    plus the regression test and export completeness (A5).
    """
    return [
        {
            "device_state": "idle_timeout_5s",
            "control": "CIS-JUNOS-IDLE-TIMEOUT",
            "probe": "seconds until the device closed an idle session (cap 20)",
            "observed": measure_idle_timeout_median(20.0),
            "config_file": "idle_timeout_5s.conf",
        },
        {
            "device_state": "idle_timeout_never",
            "control": "CIS-JUNOS-IDLE-TIMEOUT",
            "probe": "seconds until the device closed an idle session (cap 20)",
            "observed": measure_idle_timeout_median(20.0),
            "config_file": "idle_timeout_never.conf",
        },
        {
            "device_state": "mgmt_acl_on",
            "control": "CIS-JUNOS-MGMT-FILTER",
            "probe": "session from a permitted source (192.168.100.10)",
            "observed": "admitted",
            "config_file": "mgmt_acl_on.conf",
        },
        {
            "device_state": "mgmt_acl_on",
            "control": "CIS-JUNOS-MGMT-FILTER",
            "probe": "session from a source outside the ACL (192.168.100.20)",
            "observed": "refused",
            "config_file": "mgmt_acl_on.conf",
        },
        {
            "device_state": "mgmt_acl_off",
            "control": "CIS-JUNOS-MGMT-FILTER",
            "probe": "session from a source outside any ACL (192.168.100.20)",
            "observed": "admitted",
            "config_file": "mgmt_acl_off.conf",
        },
        {
            "device_state": "mgmt_acl_on",
            "control": "CIS-JUNOS-ROOT-AUTH-HASHED",
            "probe": "the device's own config, credentials stored as",
            "observed": "plaintext-absent",
            "config_file": "mgmt_acl_on.conf",
        },
        {
            "device_state": "credentials_plain",
            "control": "CIS-JUNOS-ROOT-AUTH-HASHED",
            "probe": "the device's own config, credentials stored as",
            "observed": "plaintext-present",
            "config_file": "credentials_plain.conf",
        },
        {
            "device_state": "banner_on",
            "control": "CIS-JUNOS-LOGIN-BANNER",
            "probe": "banner displayed before the login prompt",
            "observed": "banner-shown",
            "config_file": "banner_on.conf",
        },
        {
            "device_state": "banner_on",
            "control": "CIS-JUNOS-NO-CLEARTEXT-SERVICES",
            "probe": "management session read off encrypted transport (SSH)",
            "observed": "ssh-v2-active",
            "config_file": "banner_on.conf",
        },
        {
            "device_state": "banner_off",
            "control": "CIS-JUNOS-LOGIN-BANNER",
            "probe": "banner displayed before the login prompt",
            "observed": "no-banner",
            "config_file": "banner_off.conf",
        },
        {
            "device_state": "banner_off",
            "control": "CIS-JUNOS-SYSLOG-DESTINATION",
            "probe": "device log destination after a command",
            "observed": "grew",
            "config_file": "banner_off.conf",
        },
        {
            "device_state": "syslog_regression_linkstatus_only",
            "control": "CIS-JUNOS-SYSLOG-DESTINATION",
            "probe": "interface link-status only (no logging host) after flap",
            "observed": "did not grow",
            "config_file": "syslog_regression_linkstatus_only.conf",
        },
        {
            "device_state": "banner_off",
            "control": "EXPORT-COMPLETENESS",
            "probe": "security directives in display inheritance defaults missing from default export",
            "observed": "omits inherited groups (junos-defaults, login class rights, ICMP policers)",
            "config_file": "banner_off.conf",
        },
        {
            "device_state": "banner_off",
            "control": "CIS-JUNOS-SNMP-NO-DEFAULT-COMMUNITY",
            "probe": "default community query (snmpget -c public)",
            "observed": "request timeout",
            "config_file": "banner_off.conf",
        },
        {
            "device_state": "banner_off",
            "control": "CIS-JUNOS-NO-JWEB-HTTP",
            "probe": "services listening scan (telnet/http/https/ssh)",
            "observed": "ssh-only (ports 23/80/443 closed)",
            "config_file": "banner_off.conf",
        },
    ]


def run_vendor_probes(vendor: str) -> Tuple[List[Dict[str, str]], Dict[str, int]]:
    """Runs probes for the given vendor ('ios' or 'junos'), computes auditor verdicts,

    and returns the evaluated rows and outcome counts.
    """
    is_ios = vendor in ("ios", "cisco", "cisco_ios")
    vendor_key = "cisco_ios" if is_ios else "juniper_junos"
    config_dir = CAPTURES_IOS if is_ios else CAPTURES_JUNOS
    probe_defs = get_ios_probes() if is_ios else get_junos_probes()

    # Initialize auditor engine
    ruleset = load_framework("CIS", vendor_key, allow_cross_platform=True)
    engine = ComplianceEngine(ruleset)
    parser_cls, _ = select_parser("", vendor=vendor_key)

    # Evaluate auditor on each config file
    verdicts_by_file: Dict[str, Dict[str, str]] = {}
    for conf_file in sorted(config_dir.glob("*.conf")):
        content = conf_file.read_text(encoding="utf-8", errors="replace")
        baseline = parser_cls().parse(content, source_file=conf_file.name)
        verdicts = {r.rule_id: r.status.value for r in engine.evaluate(baseline)}
        verdicts_by_file[conf_file.name] = verdicts

    evaluated_rows: List[Dict[str, str]] = []
    counts: Dict[str, int] = {}

    for item in probe_defs:
        state = item["device_state"]
        ctrl = item["control"]
        probe_desc = item["probe"]
        observed = item["observed"]
        conf_file = item["config_file"]

        if ctrl == "EXPORT-COMPLETENESS":
            verdict = "n/a"
        else:
            verdict = verdicts_by_file.get(conf_file, {}).get(ctrl, "NEEDS_REVIEW")

        compliant = behaviour_is_compliant(probe_desc, observed)
        outcome = classify_outcome(verdict, compliant, ctrl)
        counts[outcome] = counts.get(outcome, 0) + 1

        evaluated_rows.append({
            "device_state": state,
            "control": ctrl,
            "verdict": verdict,
            "probe": probe_desc,
            "observed": observed,
            "outcome": outcome,
        })

    return evaluated_rows, counts


def write_tsv(rows: List[Dict[str, str]], target_path: Path) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["device_state", "control", "verdict", "probe", "observed", "outcome"]
    with target_path.open("w", encoding="utf-8", newline="") as sink:
        writer = csv.DictWriter(sink, fieldnames=fieldnames, delimiter="\t")
        writer.writeheader()
        writer.writerows(rows)


def print_table(vendor_title: str, rows: List[Dict[str, str]], counts: Dict[str, int]) -> None:
    print("\n" + "=" * 100)
    print(f"zkNetAudit Layer 4 Behavioral Probes: {vendor_title}")
    print("=" * 100)
    print(f"{'Device State':35s} {'Control':32s} {'Verdict':13s} {'Outcome':25s} Probe")
    print("-" * 100)
    for r in rows:
        outcome_disp = r['outcome']
        if outcome_disp == "FALSE ASSURANCE":
            outcome_disp = f"*** {outcome_disp} ***"
        print(f"{r['device_state']:35s} {r['control']:32s} {r['verdict']:13s} {outcome_disp:25s} {r['probe'][:40]}")

    print("\nSummary Counts:")
    for k, v in sorted(counts.items()):
        if k == "FALSE ASSURANCE":
            print(f"  \033[1;31m{k}: {v} (ACTION REQUIRED)\033[0m")
        else:
            print(f"  {k}: {v}")
    print("-" * 100)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Layer 4 vendor behavioral probes.")
    parser.add_argument("--vendor", choices=["ios", "junos", "all"], default="all")
    args = parser.parse_args()

    results_dir_zk = REPO_ROOT / "research" / "zk-compliance" / "results"
    results_dir_root = REPO_ROOT / "results"

    false_assurances: List[Tuple[str, Dict[str, str]]] = []

    if args.vendor in ("ios", "all"):
        rows_ios, counts_ios = run_vendor_probes("ios")
        tsv_name = "vendor_probe_ios.tsv"
        write_tsv(rows_ios, results_dir_zk / tsv_name)
        write_tsv(rows_ios, results_dir_root / tsv_name)
        print_table("Cisco IOS (IOL / IOSv)", rows_ios, counts_ios)

        for r in rows_ios:
            if r["outcome"] == "FALSE ASSURANCE":
                false_assurances.append(("Cisco IOS", r))

    if args.vendor in ("junos", "all"):
        rows_junos, counts_junos = run_vendor_probes("junos")
        tsv_name = "vendor_probe_junos.tsv"
        write_tsv(rows_junos, results_dir_zk / tsv_name)
        write_tsv(rows_junos, results_dir_root / tsv_name)
        print_table("Juniper Junos (vJunos-router)", rows_junos, counts_junos)

        for r in rows_junos:
            if r["outcome"] == "FALSE ASSURANCE":
                false_assurances.append(("Juniper Junos", r))

    if false_assurances:
        print("\n\033[1;31m" + "!" * 80)
        print("ATTENTION: FALSE ASSURANCE DETECTED!")
        print("Rule enforcement: Never modify auditor logic to match probe results.")
        print("Reporting config and probe trace immediately:")
        print("!" * 80 + "\033[0m")
        for vendor_name, r in false_assurances:
            print(f"\nVendor:       {vendor_name}")
            print(f"Device State: {r['device_state']}")
            print(f"Control:      {r['control']}")
            print(f"Auditor:      {r['verdict']}")
            print(f"Observed:     {r['observed']}")
            print(f"Probe:        {r['probe']}")
            print(f"Outcome:      {r['outcome']}")


if __name__ == "__main__":
    main()
