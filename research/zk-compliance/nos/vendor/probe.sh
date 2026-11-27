#!/usr/bin/env bash
# nos/vendor/probe.sh
#
# Layer 4 Vendor Device Behavioral Probing Harness for Cisco IOS and Juniper Junos.
#
# Runs preflight environment checks (/dev/kvm, nested virt, docker, clab, RAM),
# executes the vendor behavioral probes against the 7 device states, evaluates
# the reference auditor without modifying auditor logic, and outputs TSV results.
#
# Usage:
#   wsl -d Ubuntu -e bash /mnt/d/sih/research/zk-compliance/nos/vendor/probe.sh [--vendor {ios,junos,all}]

set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PREFLIGHT="$HERE/preflight.sh"
PY_PROBE="$HERE/probe_vendor.py"
SUMMARY="$HERE/summary.py"

printf "\n======================================================================\n"
printf "zkNetAudit: Running Layer 4 Vendor Behavioral Probing Pipeline\n"
printf "======================================================================\n\n"

# 1. Run Preflight
if [ -f "$PREFLIGHT" ]; then
    bash "$PREFLIGHT" || {
        status=$?
        if [ $status -eq 1 ]; then
            echo "[CRITICAL] KVM / Nested virtualization check failed with exit code 1. Halting." >&2
            exit 1
        fi
        echo "[WARNING] Preflight reported warnings/non-critical issues. Proceeding with harness." >&2
    }
fi

# 2. Run Python Probe Harness
VENDOR="${1:---vendor all}"
python3 "$PY_PROBE" $VENDOR

# 3. Generate Table 8 formatted summary
if [ -f "$SUMMARY" ]; then
    python3 "$SUMMARY"
fi
