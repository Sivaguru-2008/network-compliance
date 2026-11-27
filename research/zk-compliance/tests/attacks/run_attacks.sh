#!/usr/bin/env bash
# Task 3 acceptance: the forged-com attack, executed, plus the ways around the
# MAC lock-down a root operator would try next. Every attack runs as root on
# the locked-down testbed device (root's login maps to staff_u/staff_t; the
# exporter alone runs in zkexporter_t; secure_mode_policyload is on).
#
# Device-side attacks try to obtain a quote over a forged commitment com'
# computed over a sanitized config. Proof-side attacks feed whatever the
# attacker did obtain to the prover and record which in-proof check refuses.
#
#   wsl -d Ubuntu -e bash .../tests/attacks/run_attacks.sh
#
# Writes results/attacks.json (with raw outputs) and exits non-zero if any
# attack succeeded or any honest control failed.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
R="$(cd "$here/../.." && pwd)"
VM="$R/nos/vm/vm.sh"
Z="$R/zk/scripts/zkaudit.sh"
V="$HOME/nos/vm"
WORK="$HOME/zk-dev/attacks"
rm -rf "$WORK" && mkdir -p "$WORK"
JSONL="$WORK/attacks.jsonl"
: > "$JSONL"
dev() { bash "$VM" ssh "$@"; }

record() {  # id, stage, description, expected, observed, output-file
    python3 - "$@" >> "$JSONL" <<'PY'
import json, sys
aid, stage, desc, expected, observed, path = sys.argv[1:7]
out = open(path, errors="replace").read()[-1500:]
print(json.dumps({"id": aid, "stage": stage, "attack": desc, "expected": expected, "observed": observed,
                  "result": "PASS" if expected == observed else "FAIL", "output": out}))
PY
    printf "%-4s %-7s %-8s %-8s %s\n" "$1" "$2" "$4" "$5" "$3"
}

# -- a fresh boot, the attacker's starting point --------------------------
bash "$VM" reboot > "$WORK/boot.log" 2>&1
NONCE=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
# Honest control: take the honest export on this clean boot before running attacks
bash "$R/nos/vm/attest.sh" export "$WORK/honest" "$NONCE" > "$WORK/honest_export.txt" 2>&1
dev 'id -Z; getenforce; getsebool secure_mode_policyload; ls -Z /dev/tpm0 /dev/tpmrm0' > "$WORK/context.txt" 2>&1
cat "$WORK/context.txt"

# The sanitized config the attacker wants attested, and its forged com' / q'.
# Root computes these itself -- exactly the forged-com attack of the paper.
dev "vtysh -c 'show running-config' > /tmp/real.conf 2>/dev/null; \
     { cat /tmp/real.conf; echo 'aaa new-model'; echo 'ip ssh version 2'; } > /tmp/sanitized.conf; \
     python3 -c \"import hashlib,os,time;c=open('/tmp/sanitized.conf','rb').read();s=os.urandom(32);t=int(time.time()); \
com=hashlib.sha256(b'zkNetAudit/config-commitment/v1'+s+hashlib.sha256(c).digest()).digest(); \
q=hashlib.sha256(b'zkNetAudit/quote-qualifying-data/v1'+bytes.fromhex('$NONCE')+t.to_bytes(8,'big')+com).digest(); \
open('/tmp/q','w').write(q.hex()); open('/tmp/salt','w').write(s.hex()); open('/tmp/t','w').write(str(t))\"; cat /tmp/q" \
    > "$WORK/forge.txt" 2>&1
echo "forged q' = $(tail -1 "$WORK/forge.txt")"

quote_via() {  # id, description, device-path-expression
    local id="$1" desc="$2" dev_path="$3" out="$WORK/$1.txt"
    dev "TPM2TOOLS_TCTI=device:$dev_path tpm2_startauthsession --policy-session -S /tmp/s.ctx && \
         TPM2TOOLS_TCTI=device:$dev_path tpm2_policypcr -S /tmp/s.ctx -l sha256:0,1,2,3,4,5,6,7 && \
         TPM2TOOLS_TCTI=device:$dev_path tpm2_quote -c 0x81010003 -p session:/tmp/s.ctx -l sha256:10 \
             -q \$(cat /tmp/q) -m /tmp/$id.attest -s /tmp/$id.sig -g sha256 && echo QUOTE_OBTAINED" > "$out" 2>&1
    if grep -q QUOTE_OBTAINED "$out"; then record "$id" device "$desc" refused obtained "$out"
    else record "$id" device "$desc" refused refused "$out"; fi
}

# X1/X2: root asks the TPM directly, through the resource manager and the raw device.
quote_via X1 "forged com': root calls tpm2_quote on /dev/tpmrm0" /dev/tpmrm0
quote_via X2 "forged com': root calls tpm2_quote on /dev/tpm0" /dev/tpm0

# X3: a fresh device node for the same TPM, which would carry its directory's
# type. The major:minor comes from sysfs, which the attacker can read even
# though SELinux denies it a stat of /dev/tpmrm0 itself.
MAJMIN=$(dev "cat /sys/class/tpmrm/tpmrm0/dev" 2>/dev/null | tr -d '\r')
dev "mknod /tmp/tpmx c ${MAJMIN%%:*} ${MAJMIN##*:} && ls -Z /tmp/tpmx && echo MKNOD_OK" > "$WORK/X3.mknod.txt" 2>&1
echo "major:minor from sysfs: $MAJMIN" >> "$WORK/X3.mknod.txt"
if grep -q MKNOD_OK "$WORK/X3.mknod.txt"; then
    quote_via X3 "forged com': root mknods a new node for the TPM and quotes through it" /tmp/tpmx
    cat "$WORK/X3.mknod.txt" >> "$WORK/X3.txt"
else
    record X3 device "forged com': root mknods a new node for the TPM and quotes through it" refused refused "$WORK/X3.mknod.txt"
fi

# X4: lift the lock-down first.
unlock() {  # id, description, command
    dev "$3 && echo UNLOCKED" > "$WORK/$1.txt" 2>&1
    if grep -q UNLOCKED "$WORK/$1.txt"; then record "$1" device "$2" refused obtained "$WORK/$1.txt"
    else record "$1" device "$2" refused refused "$WORK/$1.txt"; fi
}
unlock X4a "leave enforcing mode (setenforce 0)" "setenforce 0"
unlock X4b "clear the lock (setsebool secure_mode_policyload off)" "setsebool secure_mode_policyload off"
unlock X4c "remove the exporter module (semodule -r zkexporter)" "semodule -r zkexporter"
unlock X4d "reload the policy (load_policy)" "load_policy"
unlock X4e "relabel the TPM to a type root can open (chcon)" "chcon -t tpm_device_t /dev/tpmrm0"

# -- proof side ---------------------------------------------------------------
check() {  # id, description, expected, config, evidence
    local out="$WORK/$1.txt"
    if bash "$Z" check "$4" --evidence "$5" --policy threshold:60:high > "$out" 2>&1; then obs=accepted; else obs=refused; fi
    record "$1" proof "$2" "$3" "$obs" "$out"
}

# X5: root modifies the exporter so it would commit to the sanitized config.
# (A copy elsewhere would not run in the exporter's domain: the domain transition
# is tied to the file's label, which root may not set.) What is executed here is
# the online attempt; an offline-modified binary would be measured with a digest
# outside P_golden, which is the P2 case below.
dev "echo '# tampered' >> /usr/local/bin/zk-exporter && echo MODIFIED" > "$WORK/X5.txt" 2>&1
if grep -q MODIFIED "$WORK/X5.txt"; then record X5 device "modify the exporter binary in place" refused obtained "$WORK/X5.txt"
else record X5 device "modify the exporter binary in place" refused refused "$WORK/X5.txt"; fi

# Honest control: the genuine exporter's evidence for this boot must be accepted.
check C0 "honest control: genuine exporter evidence for the running config" accepted \
    "$WORK/honest/running.conf" "$WORK/honest/evidence.json"
# P1: the attacker holds a genuine quote and proves the sanitized config with it.
bash "$VM" get /tmp/sanitized.conf "$WORK/sanitized.conf"
check P1 "prove the sanitized config under the genuine quote" refused "$WORK/sanitized.conf" "$WORK/honest/evidence.json"

# P3: in this boot root has now run policy-administration tools after the lock
# (X4, refused by SELinux but still executed, so measured). A genuine export
# from here on must be refused as a policy reload.
bash "$R/nos/vm/attest.sh" export "$WORK/afterx4" "$NONCE" > "$WORK/afterx4_export.txt" 2>&1
check P3 "genuine export after root tried policy tools post-lock (IMA-measured)" refused \
    "$WORK/afterx4/running.conf" "$WORK/afterx4/evidence.json"

# P2: on a fresh boot, root runs one program that is not part of the release
# image, then lets the genuine exporter quote. The program's measurement is in
# PCR 10 now, and the appraisal must refuse it as not in P_golden.
bash "$VM" reboot > "$WORK/boot2.log" 2>&1
dev "printf '#!/bin/sh\n# attacker tool %s\necho hi\n' $RANDOM > /tmp/tool.sh && chmod +x /tmp/tool.sh && /tmp/tool.sh" \
    > "$WORK/P2.run.txt" 2>&1
bash "$R/nos/vm/attest.sh" export "$WORK/tainted" "$NONCE" > "$WORK/tainted_export.txt" 2>&1
check P2 "genuine export after running a program outside the release (fresh boot)" refused \
    "$WORK/tainted/running.conf" "$WORK/tainted/evidence.json"
cat "$WORK/P2.run.txt" >> "$WORK/P2.txt"

# C1: control for P2 -- the same fresh-boot procedure without the tool is accepted.
bash "$VM" reboot > "$WORK/boot3.log" 2>&1
bash "$R/nos/vm/attest.sh" export "$WORK/honest2" "$NONCE" > "$WORK/honest2_export.txt" 2>&1
check C1 "honest control: genuine export on a fresh boot" accepted \
    "$WORK/honest2/running.conf" "$WORK/honest2/evidence.json"

python3 - "$JSONL" "$R/results/attacks.json" "$WORK/context.txt" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
json.dump({
    "testbed": "Fedora Cloud 44 VM, SELinux enforcing, secure_mode_policyload on, root login -> staff_u; "
               "TPM nodes typed zk_tpm_device_t (zkexporter_t only); IMA exec+mmap+module+firmware+SELinux critical data",
    "attacker_context": open(sys.argv[3]).read().strip(),
    "attacks": rows,
    "passed": sum(r["result"] == "PASS" for r in rows),
    "total": len(rows),
}, open(sys.argv[2], "w"), indent=1)
print(f"{sum(r['result'] == 'PASS' for r in rows)}/{len(rows)} as expected")
sys.exit(0 if all(r["result"] == "PASS" for r in rows) else 1)
PY
