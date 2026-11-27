#!/usr/bin/env bash
# A TPM 2.0 for the emulated device.
#
# swtpm is the reference TPM 2.0 emulator (libtpms), the same software stack
# QEMU uses to give virtual machines a TPM. The signing key is created *inside*
# the TPM with fixedtpm|fixedparent|sensitivedataorigin, so the private key is
# generated on the TPM and cannot be exported -- which is the property the
# attestation assumption (A3) actually needs. It is an emulator, not a discrete
# chip: what this demonstrates is the key custody model and the signing path,
# not physical tamper resistance.
#
#   tpm.sh start        boot the TPM emulator
#   tpm.sh provision    create the device's non-extractable P-256 signing key
#   tpm.sh pubkey       print the device public key (SEC1, hex)
#   tpm.sh env          print the environment an on-box agent needs
#   tpm.sh stop
set -uo pipefail

NOS="$HOME/nos"
STATE="$NOS/dev/tpm"
export PATH="$NOS/root/usr/bin:$NOS/root/usr/sbin:$PATH"
export LD_LIBRARY_PATH="$NOS/root/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=${TPM_PORT:-2321}"

case "${1:-}" in
start)
    mkdir -p "$STATE"
    pgrep -f "swtpm socket .*$STATE" > /dev/null && { echo "TPM already running"; exit 0; }
    swtpm socket --tpm2 --tpmstate "dir=$STATE" \
        --ctrl "type=tcp,port=$((${TPM_PORT:-2321} + 1))" \
        --server "type=tcp,port=${TPM_PORT:-2321}" \
        --flags not-need-init,startup-clear --daemon || exit 1
    sleep 1
    tpm2_getcap properties-fixed 2>/dev/null | grep -A2 TPM2_PT_MANUFACTURER | head -3
    echo "TPM 2.0 emulator up on 127.0.0.1:${TPM_PORT:-2321}"
    ;;

provision)
    # The TPM holds only a few transient object slots, so the key is persisted
    # at a handle and every transient context flushed between steps.
    cd "$STATE"
    HANDLE="${TPM_HANDLE:-0x81010002}"
    tpm2_evictcontrol -C o -c "$HANDLE" > /dev/null 2>&1   # idempotent re-provision
    tpm2_flushcontext -t > /dev/null 2>&1
    tpm2_createprimary -C o -g sha256 -G ecc256 -c primary.ctx > /dev/null || exit 1
    tpm2_create -C primary.ctx -G "ecc256:ecdsa-sha256" -g sha256 \
        -u device.pub -r device.priv \
        -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign" > /dev/null || exit 1
    tpm2_flushcontext -t > /dev/null 2>&1
    tpm2_load -C primary.ctx -u device.pub -r device.priv -c device.ctx > /dev/null || exit 1
    tpm2_evictcontrol -C o -c device.ctx "$HANDLE" > /dev/null || exit 1
    tpm2_flushcontext -t > /dev/null 2>&1
    tpm2_readpublic -c "$HANDLE" -f pem -o device.pem > /dev/null || exit 1
    echo "device signing key created inside the TPM, persisted at $HANDLE"
    echo "attributes: fixedtpm|fixedparent|sensitivedataorigin -- the private key was generated"
    echo "on the TPM and has no export path"
    openssl ec -pubin -in device.pem -text -noout 2>/dev/null | head -4
    ;;

pubkey)
    openssl ec -pubin -in "$STATE/device.pem" -pubout -outform DER 2>/dev/null |
        tail -c 65 | od -An -tx1 | tr -d ' \n'; echo
    ;;

provision-ak)
    # RFC 9683: Provision Attestation Key (AK) under the Endorsement hierarchy (-C e)
    # Attributes: restricted|sign|fixedtpm|fixedparent|sensitivedataorigin
    cd "$STATE"
    AK_HANDLE="${TPM_AK_HANDLE:-0x81010003}"
    tpm2_evictcontrol -C o -c "$AK_HANDLE" > /dev/null 2>&1
    tpm2_flushcontext -t > /dev/null 2>&1
    tpm2_createprimary -C e -g sha256 -G ecc256 -c ek_primary.ctx > /dev/null || exit 1
    tpm2_create -C ek_primary.ctx -G "ecc256:ecdsa-sha256" -g sha256 \
        -u ak.pub -r ak.priv \
        -a "restricted|sign|fixedtpm|fixedparent|sensitivedataorigin|userwithauth" > /dev/null || exit 1
    tpm2_flushcontext -t > /dev/null 2>&1
    tpm2_load -C ek_primary.ctx -u ak.pub -r ak.priv -c ak.ctx > /dev/null || exit 1
    tpm2_evictcontrol -C o -c ak.ctx "$AK_HANDLE" > /dev/null || exit 1
    tpm2_flushcontext -t > /dev/null 2>&1
    tpm2_readpublic -c "$AK_HANDLE" -f pem -o ak.pem > /dev/null || exit 1
    echo "RFC 9683 Attestation Key (AK) created in Endorsement hierarchy, persisted at $AK_HANDLE"
    ;;

ak-pubkey)
    openssl ec -pubin -in "$STATE/ak.pem" -pubout -outform DER 2>/dev/null |
        tail -c 65 | od -An -tx1 | tr -d ' \n'; echo
    ;;

measure-exporter)
    # RFC 9683 / Measured Boot: Measure exporter binary and extend into PCR 10
    exporter_path="${2:?usage: tpm.sh measure-exporter <path_to_exporter>}"
    digest=$(sha256sum "$exporter_path" | awk '{print $1}')
    tpm2_pcrextend 10:sha256="$digest" > /dev/null || exit 1
    echo "extended PCR 10 with exporter digest: $digest"
    ;;

quote)
    # Keylime / RFC 9683: TPM Quote over PCR 10 with qualifying data binding salted commitment (nonce || timestamp || com)
    qualifying_data="${2:?usage: tpm.sh quote <hex_qualifying_data> <out_prefix>}"
    out_prefix="${3:-$STATE/quote}"
    AK_HANDLE="${TPM_AK_HANDLE:-0x81010003}"
    tpm2_quote -c "$AK_HANDLE" -l sha256:10 -q "$qualifying_data" \
        -m "${out_prefix}.attest" -s "${out_prefix}.sig" --pcr "${out_prefix}.pcr" > /dev/null || exit 1
    echo "TPM Quote generated over PCR 10 with qualifying data $qualifying_data"
    ;;

verify-quote)
    # Appraise TPM Quote over PCR 10 against AK pubkey, expected PCR value, and qualifying data
    ak_pem="${2:?usage: tpm.sh verify-quote <ak_pem> <hex_qualifying_data> <out_prefix>}"
    qualifying_data="${3:?usage: tpm.sh verify-quote <ak_pem> <hex_qualifying_data> <out_prefix>}"
    out_prefix="${4:-$STATE/quote}"
    tpm2_checkquote -u "$ak_pem" -m "${out_prefix}.attest" -s "${out_prefix}.sig" \
        -q "$qualifying_data" -p "${out_prefix}.pcr" > /dev/null || exit 1
    echo "TPM Quote verified successfully against PCR 10 and qualifying data $qualifying_data"
    ;;

env)
    echo "export PATH=$NOS/root/usr/bin:$NOS/root/usr/sbin:\$PATH"
    echo "export LD_LIBRARY_PATH=$NOS/root/usr/lib/x86_64-linux-gnu"
    echo "export TPM2TOOLS_TCTI=$TPM2TOOLS_TCTI"
    echo "# device key context: $STATE/device.ctx"
    echo "# RFC 9683 AK handle: ${TPM_AK_HANDLE:-0x81010003}"
    ;;

stop)
    pkill -f "swtpm socket .*$STATE" && echo "TPM stopped"
    ;;

*)
    sed -n '2,18p' "$0"; exit 2
    ;;
esac
