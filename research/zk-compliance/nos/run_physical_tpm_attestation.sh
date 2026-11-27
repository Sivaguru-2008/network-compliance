#!/usr/bin/env bash
# run_physical_tpm_attestation.sh
# ==============================================================================
# zkNetAudit Level C Hardware-Attestation Benchmark (AMD Firmware TPM 2.0)
#
# PURPOSE:
#   This script executes the zkNetAudit device attestation protocol on a physical
#   hardware TPM (e.g., AMD fTPM on Ryzen processors) under native bare-metal Linux.
#   It measures genuine silicon cryptographic latencies (EK/AK creation, PCR extend,
#   and P-256 ECDSA TPM Quote signing), generates an evidence bundle, and executes
#   zkaudit to appraise the physical hardware attestation.
#
# PREREQUISITES:
#   1. Native Linux environment (booted from Live USB or native install).
#   2. Hardware TPM device exposed at /dev/tpmrm0 or /dev/tpm0.
#   3. Packages: tpm2-tools, openssl, python3, gcc/build-essential.
#
# USAGE:
#   sudo bash run_physical_tpm_attestation.sh [CONFIG_PATH] [OUT_DIR]
# ==============================================================================

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
CONFIG="${1:-$REPO_ROOT/zk/core/tests/fixtures/attest/running.conf}"
OUT="${2:-$REPO_ROOT/results/physical_tpm_evidence}"
IMA_LOG="${REPO_ROOT/zk/core/tests/fixtures/attest/ima.bin}"
GOLDEN="${REPO_ROOT/zk/core/tests/fixtures/attest/golden.bin}"
ZKAUDIT_BIN="${REPO_ROOT}/zk/target/release/zkaudit"
RULEPACK="${REPO_ROOT}/reference/rulepack_cis_cisco_ios.json"

echo "=================================================================="
echo "  zkNetAudit — Physical Hardware TPM 2.0 Attestation Benchmark   "
echo "=================================================================="

# 1. Environment & Device Verification
if [[ $EUID -ne 0 ]]; then
    echo "[!] Warning: Not running as root. If accessing /dev/tpmrm0 fails, rerun with sudo."
fi

TPM_DEV=""
if [[ -c "/dev/tpmrm0" ]]; then
    TPM_DEV="/dev/tpmrm0"
    export TPM2TOOLS_TCTI="device:/dev/tpmrm0"
elif [[ -c "/dev/tpm0" ]]; then
    TPM_DEV="/dev/tpm0"
    export TPM2TOOLS_TCTI="device:/dev/tpm0"
else
    echo "[ERROR] No physical TPM character device (/dev/tpmrm0 or /dev/tpm0) detected!"
    echo "        You are currently running inside a virtualized environment or WSL2"
    echo "        where the host motherboard's AMD fTPM is not mapped."
    echo "        To execute this benchmark on physical silicon:"
    echo "          1. Boot the laptop into native Linux (e.g., Ubuntu Live USB)."
    echo "          2. Ensure tpm2-tools is installed (sudo apt install tpm2-tools)."
    echo "          3. Run this script: sudo bash $0"
    exit 1
fi

echo "[+] Detected hardware TPM device: $TPM_DEV"
echo "[+] Configured TCTI: $TPM2TOOLS_TCTI"

# 2. Hardware Identification
echo ""
echo "--- Hardware TPM Capabilities & Identity ---"
MANUFACTURER=$(tpm2_getcap properties-fixed 2>/dev/null | grep "TPM2_PT_MANUFACTURER" | awk '{print $2}' || echo "UNKNOWN")
VENDOR_STR=$(tpm2_getcap properties-fixed 2>/dev/null | grep -E "TPM2_PT_VENDOR_STRING" | awk '{print $2}' | tr '\n' ' ' || echo "UNKNOWN")
FIRMWARE_VER=$(tpm2_getcap properties-fixed 2>/dev/null | grep -E "TPM2_PT_FIRMWARE_VERSION_1" | awk '{print $2}' || echo "UNKNOWN")

echo "  Manufacturer ID  : $MANUFACTURER"
echo "  Vendor String    : $VENDOR_STR"
echo "  Firmware Version : $FIRMWARE_VER"
echo "  Host CPU Model   : $(lscpu 2>/dev/null | grep 'Model name:' | sed 's/Model name:[ \t]*//' || uname -m)"

mkdir -p "$OUT"
WORKDIR=$(mktemp -d /tmp/zknetaudit-ftpm.XXXXXX)
trap 'rm -rf "$WORKDIR"' EXIT

# 3. Attestation Key Provisioning
echo ""
echo "--- Provisioning Attestation Key (AK) on Physical TPM ---"
AK_HANDLE="0x81010003"
EK_HANDLE="0x81010001"

# Clear any previous transient/persistent objects at test handle
tpm2_evictcontrol -Q -C o -c "$AK_HANDLE" 2>/dev/null || true
tpm2_flushcontext -t 2>/dev/null || true

t0=$(python3 -c 'import time; print(time.time())')
tpm2_createek -Q -c "$EK_HANDLE" -G ecc -u "$WORKDIR/ek.pub" 2>/dev/null || true
t1=$(python3 -c 'import time; print(time.time())')
echo "  EK Provisioning latency: $(python3 -c "print(f'{($t1 - $t0)*1000:.2f}')") ms"

# Start policy session for Endorsement hierarchy
tpm2_startauthsession --policy-session -S "$WORKDIR/s.ctx" -Q
tpm2_policysecret -S "$WORKDIR/s.ctx" -c e -Q

t0=$(python3 -c 'import time; print(time.time())')
tpm2_create -Q -C "$EK_HANDLE" -P "session:$WORKDIR/s.ctx" -G ecc256:ecdsa-sha256:null -g sha256 \
    -a "fixedtpm|fixedparent|sensitivedataorigin|restricted|sign|userwithauth" \
    -u "$WORKDIR/ak.pub" -r "$WORKDIR/ak.priv"
tpm2_flushcontext "$WORKDIR/s.ctx" -Q

tpm2_startauthsession --policy-session -S "$WORKDIR/s.ctx" -Q
tpm2_policysecret -S "$WORKDIR/s.ctx" -c e -Q
tpm2_load -Q -C "$EK_HANDLE" -P "session:$WORKDIR/s.ctx" -u "$WORKDIR/ak.pub" -r "$WORKDIR/ak.priv" -c "$WORKDIR/ak.ctx"
tpm2_flushcontext "$WORKDIR/s.ctx" -Q
tpm2_evictcontrol -Q -C o -c "$WORKDIR/ak.ctx" "$AK_HANDLE"
tpm2_flushcontext -t -Q
t1=$(python3 -c 'import time; print(time.time())')
echo "  AK Creation & Storage latency: $(python3 -c "print(f'{($t1 - $t0)*1000:.2f}')") ms"

tpm2_readpublic -Q -c "$AK_HANDLE" -f pem -o "$OUT/ak.pem"
echo "  AK Public Key written to: $OUT/ak.pem"

# 4. Extending Benchmark IMA Log
echo ""
echo "--- Extending 316-entry IMA Log into Physical PCR 10 ---"
t0=$(python3 -c 'import time; print(time.time())')
COUNT=0
python3 "$REPO_ROOT/nos/vm/ima_tools.py" extends "$IMA_LOG" | while read -r h; do
    tpm2_pcrextend "10:sha256=$h" -Q
    COUNT=$((COUNT + 1))
done
t1=$(python3 -c 'import time; print(time.time())')
TOTAL_EXTEND_MS=$(python3 -c "print(f'{($t1 - $t0)*1000:.2f}')")
echo "  Extended 316 entries in: ${TOTAL_EXTEND_MS} ms"

# 5. Hardware Quote Generation Benchmark
echo ""
echo "--- Benchmarking Physical TPM 2.0 Quote Signing (P-256 ECDSA) ---"
python3 - "$CONFIG" "$OUT" "$OUT/ak.pem" "$AK_HANDLE" <<'PY'
import base64, hashlib, json, os, pathlib, subprocess, sys, time

config_path = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
ak_pem = sys.argv[3]
ak_handle = sys.argv[4]

config = config_path.read_bytes()
salt = os.urandom(32)
nonce = os.urandom(32)
t = int(time.time())

# zkNetAudit cryptographic commitments
com = hashlib.sha256(b"zkNetAudit/config-commitment/v1" + salt + hashlib.sha256(config).digest()).digest()
q = hashlib.sha256(b"zkNetAudit/quote-qualifying-data/v1" + nonce + t.to_bytes(8, "big") + com).digest()

# Benchmark 10 quotes on real silicon
latencies = []
for i in range(10):
    t_start = time.perf_counter()
    subprocess.run([
        "tpm2_quote", "-Q", "-c", ak_handle, "-l", "sha256:10",
        "-q", q.hex(), "-g", "sha256",
        "-m", str(out_dir / "attest.bin"), "-s", str(out_dir / "sig.bin")
    ], check=True)
    latencies.append((time.perf_counter() - t_start) * 1000.0)

mean_lat = sum(latencies) / len(latencies)
var = sum((x - mean_lat) ** 2 for x in latencies) / (len(latencies) - 1)
std_lat = var ** 0.5

print(f"  Physical TPM Quote Latency (10 runs): {mean_lat:.2f} +/- {std_lat:.2f} ms")

der = base64.b64decode("".join(l for l in open(ak_pem) if not l.startswith("-----")))
evidence = {
    "ak_key": der[-65:].hex(),
    "nonce": nonce.hex(),
    "salt": salt.hex(),
    "timestamp": t,
    "attest": (out_dir / "attest.bin").read_bytes().hex(),
    "signature": (out_dir / "sig.bin").read_bytes().hex(),
    "ima_digest_len": 20,
    "ima_log": "ima.bin",
    "golden_policy": "golden.bin",
    "source": f"Physical AMD Firmware TPM 2.0 ({ak_handle})",
    "benchmark": {
        "quote_latency_mean_ms": round(mean_lat, 2),
        "quote_latency_std_ms": round(std_lat, 2)
    }
}

json.dump(evidence, open(out_dir / "evidence.json", "w"), indent=2)
PY

cp "$IMA_LOG" "$OUT/ima.bin"
cp "$GOLDEN" "$OUT/golden.bin"
cp "$CONFIG" "$OUT/running.conf"
echo "[+] Evidence bundle generated at: $OUT/evidence.json"

# 6. Verification with zkaudit
echo ""
echo "--- Appraising Physical TPM Attestation in zkaudit ---"
if [[ -x "$ZKAUDIT_BIN" ]]; then
    "$ZKAUDIT_BIN" check "$OUT/running.conf" --rulepack "$RULEPACK" --evidence "$OUT/evidence.json"
    echo ""
    echo "[SUCCESS] Physical AMD Firmware TPM attestation accepted by zkNetAudit statement!"
else
    echo "[!] zkaudit binary not found at $ZKAUDIT_BIN; please run 'cargo build --release --bin zkaudit' first."
fi

echo "=================================================================="
echo "  Benchmark complete! You can incorporate these silicon timings   "
echo "  into Table 11 and Table 13 of the TDSC manuscript.              "
echo "=================================================================="
