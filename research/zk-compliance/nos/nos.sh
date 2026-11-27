#!/usr/bin/env bash
# A network OS in the loop, without a hypervisor or a licensed image.
#
# FRRouting is a production routing stack (it is the control plane in Cumulus
# Linux and SONiC) with an IOS-like CLI: `line vty`, `access-class`,
# `exec-timeout`, `service password-encryption`, `log file`. We run one FRR
# daemon unprivileged, from a package extracted into $HOME, with `-S` (skip the
# capability and set-uid dance) and `-Z` (no zebra). That gives a real device
# CLI whose *behaviour* we can probe, which is the point: everything else in
# this paper compares our auditor against another auditor.
#
#   nos.sh setup                 extract the packages (once)
#   nos.sh start [config]        boot the device with a configuration
#   nos.sh stop
#   nos.sh vty "cmd" ["cmd"...]  run commands on the device, enable mode
#   nos.sh capture FILE          write the device's own show running-config
#   nos.sh connect-from ADDR     open a VTY session sourced from ADDR (for ACLs)
set -uo pipefail

NOS="$HOME/nos"
DEV="$NOS/dev"
BIN="$NOS/root/usr/lib/frr/bgpd"
PORT="${NOS_PORT:-2605}"
LOGIN_PASSWORD="${NOS_LOGIN_PASSWORD:-zebra}"
ENABLE_PASSWORD="${NOS_ENABLE_PASSWORD:-lab-enable-secret}"
export LD_LIBRARY_PATH="$NOS/root/usr/lib/x86_64-linux-gnu/frr:$NOS/root/usr/lib/x86_64-linux-gnu"

# Drop telnet negotiation bytes and the CRs the VTY sends; keep newlines.
strip_telnet() { tr -d '\000-\010\013-\037\177-\377'; }

case "${1:-}" in
setup)
    mkdir -p "$NOS/debs" "$NOS/root" "$DEV/etc" "$DEV/run" "$DEV/log"
    cd "$NOS/debs"
    apt-get download frr libjson-c5 libyang3 libcares2 liblua5.4-0 libunwind8 \
        libreadline8t64 libcap2 || exit 1
    for package in *.deb; do dpkg-deb -x "$package" "$NOS/root"; done
    "$BIN" --version | head -1
    ;;

start)
    config="${2:-$DEV/etc/frr.conf}"
    [ -f "$config" ] || { echo "no such config: $config" >&2; exit 1; }
    cp "$config" "$DEV/etc/running-boot.conf"
    "$BIN" -S -Z -p 0 -A 127.0.0.1 -P "$PORT" -f "$DEV/etc/running-boot.conf" \
        -i "$DEV/run/bgpd.pid" --vty_socket "$DEV/run" --log "file:$DEV/log/bgpd.log" -d 2>/dev/null
    for _ in $(seq 20); do
        ss -ltn 2>/dev/null | grep -q ":$PORT " && { echo "device up on 127.0.0.1:$PORT"; exit 0; }
        sleep 0.3
    done
    echo "device did not come up" >&2; exit 1
    ;;

stop)
    [ -f "$DEV/run/bgpd.pid" ] && kill "$(cat "$DEV/run/bgpd.pid")" 2>/dev/null
    sleep 0.5; rm -f "$DEV/run/bgpd.pid"
    ;;

vty)
    shift
    { printf '%s\nenable\n%s\nterminal length 0\n' "$LOGIN_PASSWORD" "$ENABLE_PASSWORD"
      for command in "$@"; do printf '%s\n' "$command"; done
      printf 'exit\n'; sleep 1; } | timeout 15 nc 127.0.0.1 "$PORT" | strip_telnet
    ;;

capture)
    out="${2:-/dev/stdout}"
    "$0" vty "show running-config" |
        awk '/^Current configuration:/{grab=1; next} /^end$/{if (grab) {print "end"; exit}} grab' |
        sed 's/^nos-lab[#>] *//' > "$out"
    ;;

connect-from)
    # Source address decides whether `access-class` admits the session.
    printf '%s\n' "$LOGIN_PASSWORD" | timeout 6 nc -s "${2:-127.0.0.1}" 127.0.0.1 "$PORT" | strip_telnet
    ;;

*)
    sed -n '2,20p' "$0"
    exit 2
    ;;
esac
