#!/usr/bin/env bash
# Drive the provisioned device (root already confined to staff_t).
#
#   attest.sh reference         reboot; export once; build P_golden from that boot's IMA log
#                               -> ~/nos/vm/reference/{ima.bin,golden.bin,evidence.json,...}
#   attest.sh export DIR NONCE  in the current boot, ask the measured exporter for evidence
#                               bound to NONCE; fetch it (plus the reference golden policy) to DIR
#
# The golden-policy authority's inputs are named here and nowhere else:
#   exporter   zk-exporter (logged as /usr/local/bin/zk-exporter on merged-sbin Fedora)
#   MAC state  selinux-policy-hash (the locked state; see ima_tools.build_golden)
#   reload     the SELinux policy-administration tools
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
V="$HOME/nos/vm"
VM="$here/vm.sh"
RELOAD=(--reload load_policy --reload semodule --reload setsebool --reload setenforce --reload semanage)

export_to() {  # DIR NONCE
    local dir="$1" nonce="$2" tmp="/tmp/zkx.$RANDOM"
    # The caller (staff_t) creates the directory, so the files the exporter writes into it
    # inherit a type the operator can read back; the exporter domain itself is not changed.
    bash "$VM" ssh "mkdir -p $tmp && /usr/local/sbin/zk-exporter export --nonce $nonce --out $tmp"
    rm -rf "$dir" && mkdir -p "$dir"
    for f in evidence.json ima.bin running.conf; do bash "$VM" get "$tmp/$f" "$dir/$f"; done
}

case "${1:-}" in
reference)
    bash "$VM" reboot
    bash "$VM" ssh 'id -Z; systemctl is-active zk-lockdown; getsebool secure_mode_policyload'
    export_to "$V/reference" "$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
    # The release manifest: digests of every executable and shared library the image
    # ships. A vendor would publish this from its build; it is taken here from the
    # reference device, which runs the unmodified image (DECISIONS.md D11).
    bash "$VM" ssh "find /usr /etc -xdev -type f \( -perm /111 -o -name '*.so' -o -name '*.so.*' \) -print0 2>/dev/null \
        | xargs -0 sha256sum 2>/dev/null" > "$V/reference/manifest.sha256" || true
    echo "release manifest: $(wc -l < "$V/reference/manifest.sha256") files"
    python3 "$here/ima_tools.py" summary "$V/reference/ima.bin"
    python3 "$here/ima_tools.py" golden "$V/reference/ima.bin" --out "$V/reference/golden.bin" \
        --manifest "$V/reference/manifest.sha256" \
        --exporter zk-exporter --mac-event selinux-policy-hash "${RELOAD[@]}"
    ;;
export)
    export_to "$2" "$3"
    cp "$V/reference/golden.bin" "$2/golden.bin"
    ;;
*)
    sed -n '2,12p' "$0"; exit 2 ;;
esac
