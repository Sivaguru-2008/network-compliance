#!/usr/bin/env bash
# The device testbed: a Fedora Cloud VM with a TPM 2.0 (swtpm), measured boot
# (SeaBIOS -> PCRs 0-7), Linux IMA into PCR 10, SELinux enforcing, and
# FRRouting as the NOS. Runs as an ordinary user: QEMU and swtpm come from
# ~/nos/root (fetch_qemu.sh, nos.sh), the VM runs under TCG (no /dev/kvm).
#
#   vm.sh create     fresh overlay disk + fresh TPM state + first boot (cloud-init)
#   vm.sh boot       boot the existing disk and TPM state
#   vm.sh ssh CMD    run a command in the VM as root
#   vm.sh put SRC DST / get SRC DST
#   vm.sh stop       power off (ACPI), then kill if it does not go
#   vm.sh reboot     stop + boot, keeping disk and TPM state
#
# State lives in ~/nos/vm (never the repo). The serial console is logged to
# ~/nos/vm/console.log.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HOME/nos/root"
V="$HOME/nos/vm"
BASE="$V/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2"
DISK="$V/device.qcow2"
TPM="$V/tpm"
SSH_PORT="${VM_SSH_PORT:-2222}"
HTTP_PORT="${VM_HTTP_PORT:-8123}"
export LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu:$ROOT/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"
export PATH="$ROOT/usr/bin:$ROOT/usr/sbin:$PATH"
SSH=(ssh -q -i "$V/id_ed25519" -p "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
     -o ConnectTimeout=10 root@127.0.0.1)

start_tpm() {
    mkdir -p "$TPM"
    pkill -f "swtpm socket .*$TPM" 2> /dev/null
    swtpm socket --tpm2 --tpmstate "dir=$TPM" --ctrl "type=unixio,path=$TPM/swtpm.sock" \
        --log "file=$TPM/swtpm.log,level=1" --daemon || exit 1
}

boot() {
    start_tpm
    qemu-system-x86_64 -name zkdevice -machine q35 -accel tcg,thread=multi -cpu max -smp 4 -m 3072 \
        -L "$ROOT/usr/share/qemu" -L "$ROOT/usr/share/seabios" \
        -drive "file=$DISK,if=virtio,format=qcow2" \
        -chardev "socket,id=chrtpm,path=$TPM/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm \
        -device tpm-tis,tpmdev=tpm0 \
        -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" -device virtio-net-pci,netdev=n0 \
        -smbios "type=1,serial=ds=nocloud;s=http://10.0.2.2:$HTTP_PORT/" \
        -display none -serial "file:$V/console.log" -monitor "unix:$V/monitor.sock,server,nowait" \
        -pidfile "$V/qemu.pid" -daemonize || exit 1
    echo "booting (TCG); waiting for ssh on :$SSH_PORT"
    for _ in $(seq 1 180); do
        "${SSH[@]}" true 2> /dev/null && { echo "up"; return 0; }
        sleep 5
    done
    echo "VM did not come up; see $V/console.log" >&2
    return 1
}

stop() {
    [ -f "$V/qemu.pid" ] || return 0
    local pid; pid=$(cat "$V/qemu.pid")
    "${SSH[@]}" systemctl poweroff 2> /dev/null
    for _ in $(seq 1 60); do kill -0 "$pid" 2> /dev/null || break; sleep 2; done
    kill "$pid" 2> /dev/null
    rm -f "$V/qemu.pid"
    pkill -f "swtpm socket .*$TPM" 2> /dev/null
    return 0
}

case "${1:-}" in
create)
    stop
    [ -f "$V/id_ed25519" ] || ssh-keygen -q -t ed25519 -N "" -f "$V/id_ed25519"
    rm -rf "$TPM" "$DISK"
    qemu-img create -q -f qcow2 -b "$BASE" -F qcow2 "$DISK" 20G
    # cloud-init NoCloud over HTTP from the host (no ISO tooling needed).
    mkdir -p "$V/seed"
    sed "s|@SSH_KEY@|$(cat "$V/id_ed25519.pub")|" "$here/cloud-init/user-data" > "$V/seed/user-data"
    printf 'instance-id: zkdevice-%s\nlocal-hostname: zkdevice\n' "$(date +%s)" > "$V/seed/meta-data"
    : > "$V/seed/vendor-data"
    pkill -f "http.server $HTTP_PORT" 2> /dev/null
    (cd "$V/seed" && nohup python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 > "$V/seed.log" 2>&1 &)
    : > "$V/console.log"
    boot
    ;;
boot)    boot ;;
stop)    stop ;;
reboot)  stop; : > "$V/console.log"; boot ;;
ssh)     shift; "${SSH[@]}" "$@" ;;
put)     scp -q -i "$V/id_ed25519" -P "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
             -r "$2" "root@127.0.0.1:$3" ;;
get)     scp -q -i "$V/id_ed25519" -P "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
             -r "root@127.0.0.1:$2" "$3" ;;
*)       sed -n '2,17p' "$0"; exit 2 ;;
esac
