#!/usr/bin/env python3
"""Run the guest (zkaudit check: executor, same guest as the prover) on the
physical-fTPM evidence from tbs_tpm.py, honest and tampered. Run in WSL:

    python3 nos/hwtpm/check_hwtpm.py           honest + tampered, executor only
    python3 nos/hwtpm/check_hwtpm.py --prove   one succinct proof + verification (results/hwtpm/hwtpm_proof.json)

Writes results/hwtpm/hwtpm_attestation.json (merging the TPM-side timings from
results/hwtpm/evidence_run.json).
"""
import json, os, pathlib, shutil, subprocess, sys

R = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(R / "nos" / "vm"))
import ima_tools  # noqa: E402

EV = R / "results" / "hwtpm" / "ev"
WORK = R / "results" / "hwtpm" / "cases"
POLICY = "threshold:60:high"


def case(name, mutate):
    d = WORK / name
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(EV, d)
    mutate(d)
    p = subprocess.run(["bash", str(R / "zk" / "scripts" / "zkaudit.sh"), "check", str(d / "running.conf"),
                        "--evidence", str(d / "evidence.json"), "--policy", POLICY], capture_output=True, text=True)
    out = p.stdout + p.stderr
    verdict = "ACCEPT" if out.lstrip().startswith("ACCEPT") and p.returncode == 0 else "REJECT"
    lines = out.splitlines()
    at = next((i for i, l in enumerate(lines) if "panicked at" in l), None)
    reason = lines[at + 1].strip() if at is not None and at + 1 < len(lines) else ""
    print(f"{name:28s} {verdict}  {reason}")
    return {"case": name, "verdict": verdict, "exit": p.returncode, "reason": reason}


def edit_json(d, key, fn):
    ev = json.loads((d / "evidence.json").read_text())
    ev[key] = fn(ev[key])
    (d / "evidence.json").write_text(json.dumps(ev, indent=1))


def flip_hex(h, i):
    b = bytearray(bytes.fromhex(h)); b[i] ^= 1
    return b.hex()


def extra_data_offset(attest_hex):
    a = bytes.fromhex(attest_hex)
    signer = int.from_bytes(a[6:8], "big")
    return 8 + signer + 2  # magic, type, TPM2B qualifiedSigner, extraData size


def tamper_log(mode):
    def f(d):
        log = (d / "ima.bin").read_bytes()
        (d / "ima.bin").write_bytes(ima_tools.tamper(log, mode, 20, None))
    return f


def golden_missing_logged_entry(d):
    g = ima_tools.decode_golden((d / "golden.bin").read_bytes())
    roles = set(g["mac_policy"]) | set(g["exporter"]) | set(g["reload"])
    victim = next(e["digest"] for e in ima_tools.parse((d / "ima.bin").read_bytes(), 20)[1:]
                  if e["digest"] not in roles and e["digest"] in set(g["allowed"]))
    g["allowed"] = [x for x in g["allowed"] if x != victim]
    (d / "golden.bin").write_bytes(ima_tools.encode_golden(g["allowed"], g["mac_policy"], g["exporter"], g["reload"]))


def other_config(d):
    c = d / "running.conf"
    c.write_bytes(c.read_bytes() + b"\n! a line the device never ran\n")


def zk(*args):
    p = subprocess.run(["bash", str(R / "zk" / "scripts" / "zkaudit.sh"), *map(str, args)], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def prove_and_verify():
    """One succinct proof over the honest silicon evidence, verified as the e2e verifier does.
    Run with nothing else on the CPU. Writes results/hwtpm/hwtpm_proof.json."""
    import re, time
    po2 = os.environ.get("PO2", "19")
    receipt = WORK / "honest.receipt"
    WORK.mkdir(parents=True, exist_ok=True)
    rc, out = zk("prove", EV / "running.conf", "--evidence", EV / "evidence.json", "--policy", POLICY,
                 "--po2", po2, "--kind", "succinct", "--receipt", receipt)
    (WORK / "prove.log").write_text(out)
    g = lambda p, c=float: (lambda m: c(m.group(1)) if m else None)(re.search(p, out, re.M))
    golden = zk("golden-hash", EV / "golden.bin")[1].split()[0]
    rp = zk("rulepack-hash")[1].split()[0]
    age = int(time.time()) - ev["timestamp"]
    rcv, vout = zk("verify", receipt, "--expect-rulepack", rp, "--expect-device", ev["ak_key"],
                   "--expect-golden", golden, "--expect-nonce", ev["nonce"], "--expect-policy", POLICY,
                   "--max-age", age + 3600)
    (WORK / "verify.log").write_text(vout)
    gv = lambda p: (lambda m: float(m.group(1)) if m else None)(re.search(p, vout, re.M))
    res = {"po2": int(po2), "prove_exit": rc, "segments": g(r"^segments\s+(\d+)", int),
           "total_cycles_padded": g(r"^cycles\s+total (\d+)", int), "user_cycles": g(r"user (\d+)", int),
           "prove_s": g(r"^prove time\s+([\d.]+)"), "seal_bytes": g(r"^seal size\s+(\d+)", int),
           "verify_valid": rcv == 0 and "receipt VALID" in vout, "verify_seal_ms": gv(r"^verify seal\s+([\d.]+)"),
           "verify_end_to_end_ms": gv(r"^verify end-to-end\s+([\d.]+)"),
           "evidence_age_at_verify_s": age, "runs": 1}
    (R / "results" / "hwtpm" / "hwtpm_proof.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))


ev = json.loads((EV / "evidence.json").read_text())
if sys.argv[1:] == ["--prove"]:
    prove_and_verify()
    sys.exit(0)
xo = extra_data_offset(ev["attest"])
cases = [
    case("honest", lambda d: None),
    case("tampered_extraData", lambda d: edit_json(d, "attest", lambda h: flip_hex(h, xo + 3))),
    case("tampered_signature", lambda d: edit_json(d, "signature", lambda h: flip_hex(h, len(h) // 2 - 1))),
    case("other_config_same_quote", other_config),
    case("tampered_log_entry", tamper_log("flip-file-digest")),
    case("log_pcr_mismatch_dropped", tamper_log("drop-entry")),
    case("entry_not_in_golden", golden_missing_logged_entry),
]
expected = {"honest": "ACCEPT"}
for c in cases:
    c["expected"] = expected.get(c["case"], "REJECT")
    c["as_expected"] = c["verdict"] == c["expected"]
raw = (R / "results" / "hwtpm" / "evidence_run.json").read_bytes()  # Windows PowerShell 5.1 '>' writes UTF-16
tpm = json.loads(raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig"))
out = {
    "what": "AK quote + IMA replay/appraisal in the guest, on evidence signed by this machine's physical TPM",
    "evidence_source": ev.get("source"),
    "limits": ["IMA log replayed from the testbed VM, not measured by this machine's boot",
               "AK is a transient restricted P-256 key in the TPM's NULL hierarchy: no EK credential activation, no PCR policy",
               "Windows TBS, elevated (TBS blocks TPM2_PCR_Extend for non-admin callers)"],
    "tpm_side": tpm, "policy": POLICY, "cases": cases,
    "all_as_expected": all(c["as_expected"] for c in cases),
}
(R / "results" / "hwtpm" / "hwtpm_attestation.json").write_text(json.dumps(out, indent=1))
print("all as expected:", out["all_as_expected"])
