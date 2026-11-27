#!/usr/bin/env bash
# RETIRED 2026-09-28. This script used the per-device ECDSA signature (device-keygen /
# device-export / --attestation), which the relation no longer has (DECISIONS.md D1).
# Replacement: RQ1 cost vs size is zk/scripts/bench_table6.sh; RQ5 verifier checks are tests/attacks/verifier_checks.sh.
echo "retired: RQ1 cost vs size is zk/scripts/bench_table6.sh; RQ5 verifier checks are tests/attacks/verifier_checks.sh" >&2
exit 2
