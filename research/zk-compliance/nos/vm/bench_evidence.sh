#!/usr/bin/env bash
# Evidence for benchmarking an arbitrary config with attestation enabled.
#
# The testbed VM's exporter only ever quotes the VM's own running config (that
# is the point of it), so the Table 6 backbone configs cannot come from it. Fo
# those, this script plays the device on a host swtpm: it replays the VM's real
# IMA log into PCR 10 (one TPM2_PCR_Extend per entry, the template hashes the
# kernel extended), then quotes PCR 10 with extraData = q over the given config.
# The guest does exactly the same work as for VM evidence -- same log, same
# golden policy, same quote structure -- so the cycle cost is the same; only
# the TPM differs. Evidence from here is labelled as such in results.
#
#   bench_evidence.sh DEVICE CONFIG OUTDIR [IMA_LOG GOLDEN]
#
# DEVICE names a persistent AK (one per simulated device, for the fleet runs).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HOME/nos/root"
export LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"
export PATH="$ROOT/usr/bin:$ROOT/usr/sbin:$PATH"
DEVICE="$1"; CONFIG="$2"; OUT="$3"
LOG="${4:-$HOME/nos/vm/reference/ima.bin}"
GOLDEN="${5:-$HOME/nos/vm/reference/golden.bin}"
PORT="${BENCH_TPM_PORT:-2341}"
STATE="$HOME/nos/bench-tpm/$DEVICE"
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$PORT"
mkdir -p "$STATE" "$OUT"

# A fresh TPM2_Startup(CLEAR) per evidence: PCR 10 starts at zero, the
# persisted AK survives.
pkill -f "swtpm socket .*--server type=tcp,port=$PORT" 2> /dev/null || true
sleep 0.3
swtpm socket --tpm2 --tpmstate "dir=$STATE" --ctrl "type=tcp,port=$((PORT + 1))" \
    --server "type=tcp,port=$PORT" --flags not-need-init,startup-clear --daemon
sleep 0.5
if ! tpm2_readpublic -c 0x81010003 > /dev/null 2>&1; then
    # Same shape as the device's AK (nos/vm/device/zk-exporter provision): a
    # restricted ECDSA key under the persisted EK. No PCR policy here -- this
    # TPM has no measured boot -- so the key is usable with userwithauth.
    ek_session() { tpm2_startauthsession --policy-session -S "$STATE/s.ctx" && tpm2_policysecret -S "$STATE/s.ctx" -c e > /dev/null; }
    tpm2_createek -c 0x81010001 -G ecc -u "$STATE/ek.pub"
    tpm2_flushcontext -t
    ek_session
    tpm2_create -Q -C 0x81010001 -P "session:$STATE/s.ctx" -G ecc256:ecdsa-sha256:null -g sha256 \
        -a "fixedtpm|fixedparent|sensitivedataorigin|restricted|sign|userwithauth" \
        -u "$STATE/ak.pub" -r "$STATE/ak.priv"
    tpm2_flushcontext "$STATE/s.ctx"
    ek_session
    tpm2_load -Q -C 0x81010001 -P "session:$STATE/s.ctx" -u "$STATE/ak.pub" -r "$STATE/ak.priv" -c "$STATE/ak.ctx"
    tpm2_flushcontext "$STATE/s.ctx"
    tpm2_evictcontrol -Q -C o -c "$STATE/ak.ctx" 0x81010003
    tpm2_flushcontext -t
fi
tpm2_readpublic -Q -c 0x81010003 -f pem -o "$STATE/ak.pem"

python3 "$here/ima_tools.py" extends "$LOG" | while read -r h; do
    tpm2_pcrextend "10:sha256=$h"
done

python3 - "$CONFIG" "$OUT" "$STATE/ak.pem" <<'PY'
import base64, hashlib, json, os, pathlib, subprocess, sys, time
config, out, ak_pem = pathlib.Path(sys.argv[1]).read_bytes(), pathlib.Path(sys.argv[2]), sys.argv[3]
salt, nonce, t = os.urandom(32), os.urandom(32), int(time.time())
com = hashlib.sha256(b"zkNetAudit/config-commitment/v1" + salt + hashlib.sha256(config).digest()).digest()
q = hashlib.sha256(b"zkNetAudit/quote-qualifying-data/v1" + nonce + t.to_bytes(8, "big") + com).digest()
subprocess.run(["tpm2_quote", "-Q", "-c", "0x81010003", "-l", "sha256:10", "-q", q.hex(), "-g", "sha256",
                "-m", str(out / "attest.bin"), "-s", str(out / "sig.bin")], check=True)
der = base64.b64decode("".join(l for l in open(ak_pem) if not l.startswith("-----")))
json.dump({
    "ak_key": der[-65:].hex(), "nonce": nonce.hex(), "salt": salt.hex(), "timestamp": t,
    "attest": (out / "attest.bin").read_bytes().hex(), "signature": (out / "sig.bin").read_bytes().hex(),
    "ima_digest_len": 20, "ima_log": "ima.bin", "golden_policy": "golden.bin",
    "source": "host swtpm replaying the testbed VM's IMA log (bench_evidence.sh)",
}, open(out / "evidence.json", "w"), indent=1)
PY
cp "$LOG" "$OUT/ima.bin"
cp "$GOLDEN" "$OUT/golden.bin"
cp "$CONFIG" "$OUT/running.conf"
echo "evidence for $(basename "$CONFIG") from device $DEVICE in $OUT"
