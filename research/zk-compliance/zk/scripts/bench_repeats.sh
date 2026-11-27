#!/usr/bin/env bash
# RETIRED 2026-09-28. This script used the per-device ECDSA signature (device-keygen /
# device-export / --attestation), which the relation no longer has (DECISIONS.md D1).
# Replacement: prove-time dispersion is measured by nos/vm/e2e.sh (RUNS repeats of the attested proof).
echo "retired: prove-time dispersion is measured by nos/vm/e2e.sh (RUNS repeats of the attested proof)" >&2
exit 2
