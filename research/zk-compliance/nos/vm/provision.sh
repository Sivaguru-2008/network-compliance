#!/usr/bin/env bash
# Provision the device testbed (run on the host, after `vm.sh create`).
#
#  1. install the IMA policy, the SELinux module, the lock-down unit, the
#     exporter, and an FRRouting config (the NOS state being attested);
#  2. switch the kernel to IMA with SHA-256 and the ima-ng template, measuring
#     SELinux critical data from the first instruction (ima_policy=critical_data);
#  3. snapshot (root still unconfined: the recovery point), then confine root:
#     map the root login to staff_u, so an operator shell runs in staff_t. This
#     is a policy-store change, so it must happen before the lock;
#  4. reboot into the measured, locked configuration, then create the EK and
#     the AK (authPolicy = PolicyPCR 0-7) through the exporter -- the only
#     domain that can open the TPM;
#  5. enrol the AK: the verifier runs TPM2_MakeCredential against the EK, the
#     device must TPM2_ActivateCredential, which only a TPM holding both keys can.
#
# After step 3 root is staff_t and cannot write /root, so files cross over /tmp
# and the exporter prints what the verifier needs as hex.
#
# Writes ~/nos/vm/enrol/{ak.sec1,ak.name,ek.pub,enrolment.txt}.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
V="$HOME/nos/vm"
VM="$here/vm.sh"
ROOT="$HOME/nos/root"
export LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"
export PATH="$ROOT/usr/bin:$ROOT/usr/sbin:$PATH"
run() { bash "$VM" ssh "$@"; }

echo "== waiting for cloud-init packages"
for _ in $(seq 1 120); do run test -f /var/lib/zk-cloud-init-done && break; sleep 10; done
run 'rpm -q tpm2-tools frr selinux-policy-devel policycoreutils-python-utils' || exit 1

# Re-provisioning a device that is already locked down: the lock admits no
# policy change until reboot, so boot once without it (that is the point of it).
if [ "$(run 'getsebool secure_mode_policyload 2>/dev/null' | awk '{print $3}')" = on ]; then
    echo "== device is locked (secure_mode_policyload on): rebooting once without zk-lockdown"
    run 'systemctl disable zk-lockdown'
    bash "$VM" reboot
fi
if [ "$(run 'id -Z' | cut -d: -f3)" != unconfined_t ]; then
    echo "root is already confined; provision from the snapshot instead (device.provisioned.qcow2)" >&2
    exit 1
fi

echo "== installing device files"
run 'mkdir -p /root/zk /etc/ima /var/lib/zk'
for f in ima-policy zkexporter.te zkexporter.fc zk-lockdown.service zk-exporter frr.conf; do
    bash "$VM" put "$here/device/$f" "/root/zk/$f"
done
run 'set -e; cd /root/zk
     install -m 0644 ima-policy /etc/ima/ima-policy
     install -m 0755 zk-exporter /usr/local/sbin/zk-exporter
     install -m 0644 zk-lockdown.service /etc/systemd/system/zk-lockdown.service
     make -s -f /usr/share/selinux/devel/Makefile zkexporter.pp 2>/dev/null
     semodule -i zkexporter.pp
     restorecon -Fv /usr/local/bin/zk-exporter
     ls -Z /usr/local/bin/zk-exporter
     sed -i "s/^bgpd=no/bgpd=yes/" /etc/frr/daemons
     install -m 0640 -o frr -g frr frr.conf /etc/frr/frr.conf
     systemctl enable frr
     grubby --update-kernel=ALL --args="ima_policy=critical_data ima_hash=sha256 ima_template=ima-ng"'

echo "== snapshot (root still unconfined here: the recovery point)"
bash "$VM" stop
cp "$V/device.qcow2" "$V/device.unconfined.qcow2"
rm -rf "$V/tpm.unconfined" && cp -a "$V/tpm" "$V/tpm.unconfined"
bash "$VM" boot

echo "== confine root (staff_u) and enable the lock, in one session"
# Both in one ssh session: the mapping applies to the *next* login, which is
# then staff_t and can neither list the policy store nor enable units.
run 'set -e
     semanage login -m -s staff_u -r s0-s0:c0.c1023 root 2>/dev/null || semanage login -a -s staff_u -r s0-s0:c0.c1023 root
     semanage login -l | grep -E "^root|__default__"
     systemctl enable zk-lockdown'

echo "== reboot into the measured, locked configuration"
bash "$VM" reboot
run 'cat /proc/cmdline; id -Z; getenforce; getsebool secure_mode_policyload; systemctl is-active frr zk-lockdown'

echo "== EK and AK (via the exporter's domain)"
mkdir -p "$V/enrol"
run '/usr/local/sbin/zk-exporter provision' | tee "$V/enrol/provision.txt"
awk '/^ak_key/{print $2}' "$V/enrol/provision.txt" > "$V/enrol/ak.sec1"
awk '/^ak_name/{print $2}' "$V/enrol/provision.txt" > "$V/enrol/ak.name"
awk '/^ek_pub/{print $2}' "$V/enrol/provision.txt" | xxd -r -p > "$V/enrol/ek.pub"

echo "== AK enrolment: MakeCredential (verifier) / ActivateCredential (device)"
head -c 32 /dev/urandom > "$V/enrol/secret.bin"
tpm2_makecredential -T none -u "$V/enrol/ek.pub" -s "$V/enrol/secret.bin" \
    -n "$(cat "$V/enrol/ak.name")" -o "$V/enrol/cred.blob"
bash "$VM" put "$V/enrol/cred.blob" /tmp/cred.blob
recovered=$(run '/usr/local/sbin/zk-exporter activate /tmp/cred.blob' | awk '/^secret/{print $2}')
if [ "$recovered" = "$(xxd -p -c 64 "$V/enrol/secret.bin")" ]; then
    echo "AK enrolled: the device recovered the MakeCredential secret, so the AK is resident in the TPM holding this EK" |
        tee "$V/enrol/enrolment.txt"
else
    echo "AK enrolment FAILED" | tee "$V/enrol/enrolment.txt"; exit 1
fi
bash "$VM" stop
cp "$V/device.qcow2" "$V/device.provisioned.qcow2"
rm -rf "$V/tpm.provisioned" && cp -a "$V/tpm" "$V/tpm.provisioned"
echo "provisioned (root confined, AK enrolled); snapshot at device.provisioned.qcow2 + tpm.provisioned"
