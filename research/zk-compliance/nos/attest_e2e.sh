#!/usr/bin/env bash
# RETIRED 2026-09-28. This script used the per-device ECDSA signature (device-keygen /
# device-export / --attestation), which the relation no longer has (DECISIONS.md D1).
# Replacement: end-to-end attestation is nos/vm/e2e.sh.
echo "retired: end-to-end attestation is nos/vm/e2e.sh" >&2
exit 2
