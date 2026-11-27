#!/usr/bin/env bash
# RETIRED 2026-09-28. This script used the per-device ECDSA signature (device-keygen /
# device-export / --attestation), which the relation no longer has (DECISIONS.md D1).
# Replacement: the on-device exporter is nos/vm/device/zk-exporter (measured, SELinux-confined, TPM quote).
echo "retired: the on-device exporter is nos/vm/device/zk-exporter (measured, SELinux-confined, TPM quote)" >&2
exit 2
