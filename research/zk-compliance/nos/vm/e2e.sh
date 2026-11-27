#!/usr/bin/env bash
# Task 5: end-to-end attestation, re-measured with the current guest.
#
#   verifier  -> nonce N
#   device    -> the measured exporter reads the running config, draws s from the
#                TPM RNG, computes com and q, and gets an AK quote over PCR 10
#   prover    -> zkVM proof: quote verification, IMA replay + appraisal against
#                P_golden, parse + evaluate, commitments
#   verifier  -> checks the receipt against its AK, its nonce, H(P_golden), H(R),
#                the required policy and a freshness window
#
# The evidence is from a boot *after* the reference boot the golden policy was
# built from. Writes results/e2e_attest.json and refreshes the Task 1 fixture
# (zk/core/tests/fixtures/attest/).
#
#   wsl -d Ubuntu -e bash .../nos/vm/e2e.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
R="$(cd "$here/../.." && pwd)"
Z="$R/zk/scripts/zkaudit.sh"
V="$HOME/nos/vm"
WORK="$HOME/zk-dev/e2e"
RUNS="${RUNS:-3}"
PO2="${PO2:-19}"
POLICY="threshold:60:high"
mkdir -p "$WORK"

# -- a fresh boot of the device, and the verifier's challenge -------------
bash "$here/vm.sh" reboot
NONCE=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
bash "$here/attest.sh" export "$WORK/ev" "$NONCE"
python3 "$here/ima_tools.py" summary "$WORK/ev/ima.bin" | tee "$WORK/ima_summary.txt"
AK=$(python3 -c "import json;print(json.load(open('$WORK/ev/evidence.json'))['ak_key'])")
[ "$AK" = "$(cat "$V/enrol/ak.sec1")" ] || { echo "evidence AK is not the enrolled AK" >&2; exit 1; }
GOLDEN=$(bash "$Z" golden-hash "$WORK/ev/golden.bin" | awk '{print $1}')
RP=$(bash "$Z" rulepack-hash | awk '{print $1}')

# -- the fixture for the Task 1 acceptance test ---------------------------
FIX="$R/zk/core/tests/fixtures/attest"
rm -rf "$FIX" && mkdir -p "$FIX"
cp "$WORK/ev/"{evidence.json,ima.bin,running.conf,golden.bin} "$FIX/"

# The device's part is done. Stop the VM so the emulator does not compete with
# the prover for the CPU during the timed runs.
bash "$here/vm.sh" stop

# -- per-phase cycles (executor; deterministic) ---------------------------
bash "$Z" execute "$WORK/ev/running.conf" --evidence "$WORK/ev/evidence.json" --policy "$POLICY" \
    --po2 "$PO2" > "$WORK/execute.tsv"
cat "$WORK/execute.tsv"

# -- prove RUNS times, verify each receipt RUNS times ---------------------
for i in $(seq 1 "$RUNS"); do
    bash "$Z" prove "$WORK/ev/running.conf" --evidence "$WORK/ev/evidence.json" --policy "$POLICY" \
        --po2 "$PO2" --kind succinct --receipt "$WORK/r$i.receipt" > "$WORK/prove_$i.log" 2>&1
    grep -E "^segments|^cycles|^prove time|^seal size" "$WORK/prove_$i.log"
    for j in $(seq 1 "$RUNS"); do
        bash "$Z" verify "$WORK/r$i.receipt" --expect-rulepack "$RP" --expect-device "$AK" \
            --expect-golden "$GOLDEN" --expect-nonce "$NONCE" --expect-policy "$POLICY" --max-age 86400 \
            > "$WORK/verify_${i}_$j.log" 2>&1
    done
done

python3 - "$WORK" "$RUNS" "$R/results/e2e_attest.json" "$V/enrol/enrolment.txt" "$PO2" <<'PY'
import json, pathlib, re, statistics, sys
work, runs, out, enrol, po2 = pathlib.Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], int(sys.argv[5])

def grab(text, pattern, cast=float):
    m = re.search(pattern, text, re.M)
    return cast(m.group(1)) if m else None

rows = [l.split("\t") for l in (work / "execute.tsv").read_text().splitlines()]
head, row = rows[0], rows[1]
execute = dict(zip(head, row))
phases = {k: int(execute[k]) for k in ("input", "commit", "quote", "ima", "rulepack", "parse", "evaluate", "commit-journal")}
proves = []
for i in range(1, runs + 1):
    t = (work / f"prove_{i}.log").read_text()
    proves.append({
        "segments": grab(t, r"^segments\s+(\d+)", int),
        "total_cycles": grab(t, r"^cycles\s+total (\d+)", int),
        "user_cycles": grab(t, r"user (\d+)", int),
        "paging_cycles": grab(t, r"paging (\d+)", int),
        "prove_s": grab(t, r"^prove time\s+([\d.]+)"),
        "seal_bytes": grab(t, r"^seal size\s+(\d+)", int),
    })
seal, e2e, accepted = [], [], 0
for i in range(1, runs + 1):
    for j in range(1, runs + 1):
        t = (work / f"verify_{i}_{j}.log").read_text()
        if "receipt VALID" in t:
            accepted += 1
        seal.append(grab(t, r"^verify seal\s+([\d.]+)"))
        e2e.append(grab(t, r"^verify end-to-end\s+([\d.]+)"))
summary = (work / "ima_summary.txt").read_text()
prove_s = [p["prove_s"] for p in proves]
result = {
    "testbed": "Fedora Cloud 44 VM (QEMU TCG) with swtpm TPM 2.0, SeaBIOS measured boot, IMA (sha256, ima-ng/ima-buf), "
               "SELinux enforcing + secure_mode_policyload, FRRouting; AK enrolled via MakeCredential/ActivateCredential",
    "enrolment": pathlib.Path(enrol).read_text().strip(),
    "evidence_source": "the VM's measured exporter, in a boot after the reference boot P_golden was built from",
    "policy": "threshold:60:high",
    "po2": po2,
    "config_bytes": int(execute["bytes"]),
    "ima_entries": int(re.search(r"(\d+) entries", summary).group(1)),
    "ima_log_bytes": (work / "ev" / "ima.bin").stat().st_size,
    "segments": proves[0]["segments"],
    "total_cycles_padded": proves[0]["total_cycles"],
    "user_cycles": proves[0]["user_cycles"],
    "paging_cycles": proves[0]["paging_cycles"],
    "executor_cycles": int(execute["cycles"]),
    "phase_cycles": phases,
    "phase_cycles_grouped": {
        "quote_verify": phases["quote"],
        "ima_replay_appraisal": phases["ima"],
        "parse_evaluate": phases["rulepack"] + phases["parse"] + phases["evaluate"],
        "commitments": phases["input"] + phases["commit"],
        "journal": phases["commit-journal"],
        "ecdsa_device_signature": None,
    },
    "receipt_kind": "succinct",
    "seal_bytes": proves[0]["seal_bytes"],
    "prove_runs_s": prove_s,
    "prove_mean_s": statistics.mean(prove_s),
    "prove_sd_s": statistics.stdev(prove_s) if len(prove_s) > 1 else 0.0,
    "verify_seal_ms": {"runs": seal, "mean": statistics.mean(seal), "sd": statistics.stdev(seal)},
    "verify_end_to_end_ms": {"runs": e2e, "mean": statistics.mean(e2e), "sd": statistics.stdev(e2e)},
    "verifier_accepted": f"{accepted}/{runs * runs}",
    "disclosure": execute["disclosure"],
}
json.dump(result, open(out, "w"), indent=1)
print(json.dumps({k: v for k, v in result.items() if k not in ("verify_seal_ms", "verify_end_to_end_ms")}, indent=1))
PY
