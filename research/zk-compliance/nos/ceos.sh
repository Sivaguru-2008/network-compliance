#!/usr/bin/env bash
# A *vendor* network OS in the loop: Arista cEOS-lab in a container.
#
# FRRouting (nos.sh) is a real routing stack with an IOS-like CLI, but it is not
# a vendor image, and several disagreements in RQ9 exist only because FRR spells
# a control differently from IOS. cEOS is Arista's own EOS, shipped as a
# container image, so the same probes run against a dialect an operator would
# actually audit.
#
#   ceos.sh import <cEOS64-lab-*.tar.xz>   one-off: load the image
#   ceos.sh start [name]                   boot the device
#   ceos.sh vty "cmd" ["cmd"...]           run commands in enable mode
#   ceos.sh capture FILE                   the device's own show running-config
#   ceos.sh config "line" ["line"...]      apply configuration lines
#   ceos.sh port                           host port mapped to the device's telnet
#   ceos.sh stop
#
# The image is NOT redistributable and is not in the artifact: it needs a free
# arista.com account and its EULA. Everything else here is scripted.
set -uo pipefail

IMAGE="${CEOS_IMAGE:-ceos:lab}"
NAME="${CEOS_NAME:-ceos-lab}"
TELNET_PORT="${CEOS_TELNET_PORT:-2323}"

docker_ok() {
    command -v docker > /dev/null 2>&1 || { echo "docker not on PATH" >&2; return 1; }
    docker version --format '{{.Server.Version}}' > /dev/null 2>&1 || {
        echo "the Docker daemon is not reachable (start Docker Desktop)" >&2; return 1; }
}

case "${1:-}" in
import)
    docker_ok || exit 1
    tarball="${2:?usage: ceos.sh import <cEOS64-lab-*.tar.xz>}"
    [ -f "$tarball" ] || { echo "no such file: $tarball" >&2; exit 1; }
    echo "importing $(basename "$tarball") as $IMAGE (this takes a few minutes)"
    docker import "$tarball" "$IMAGE" || exit 1
    docker image inspect "$IMAGE" --format 'imported {{.Id}} ({{.Size}} bytes)'
    ;;

start)
    docker_ok || exit 1
    docker rm -f "$NAME" > /dev/null 2>&1
    # cEOS expects to boot systemd as PID 1 with its platform variables set;
    # this is the invocation Arista documents for cEOS-lab.
    docker run -d --name "$NAME" --privileged \
        -p "$TELNET_PORT:23" \
        -e INTFTYPE=eth -e ETBA=1 -e SKIP_ZEROTOUCH_BARRIER_IN_SYSDBINIT=1 \
        -e CEOS=1 -e EOS_PLATFORM=ceoslab -e container=docker \
        "$IMAGE" /sbin/init \
        systemd.setenv=INTFTYPE=eth systemd.setenv=ETBA=1 \
        systemd.setenv=SKIP_ZEROTOUCH_BARRIER_IN_SYSDBINIT=1 systemd.setenv=CEOS=1 \
        systemd.setenv=EOS_PLATFORM=ceoslab systemd.setenv=container=docker > /dev/null || exit 1
    echo -n "waiting for EOS to come up"
    for _ in $(seq 60); do
        if docker exec "$NAME" Cli -p 15 -c 'show version' > /dev/null 2>&1; then
            echo; docker exec "$NAME" Cli -p 15 -c 'show version' | head -4
            exit 0
        fi
        echo -n "."; sleep 5
    done
    echo; echo "EOS did not answer its CLI in five minutes; see: docker logs $NAME" >&2
    exit 1
    ;;

vty)
    shift
    commands=""
    for command in "$@"; do commands="${commands}${command}\n"; done
    # -p 15 runs at privilege level 15, which is enable mode.
    printf "%b" "$commands" | docker exec -i "$NAME" Cli -p 15
    ;;

config)
    shift
    commands="configure\n"
    for command in "$@"; do commands="${commands}${command}\n"; done
    commands="${commands}end\n"
    printf "%b" "$commands" | docker exec -i "$NAME" Cli -p 15 > /dev/null
    ;;

capture)
    out="${2:?usage: ceos.sh capture FILE}"
    docker exec "$NAME" Cli -p 15 -c 'show running-config' |
        tr -d '\r' | sed '/^! Command: show running-config$/d' > "$out"
    wc -l < "$out" | xargs echo "captured lines:"
    ;;

port)
    echo "$TELNET_PORT"
    ;;

stop)
    docker rm -f "$NAME" > /dev/null 2>&1 && echo "stopped $NAME"
    ;;

*)
    sed -n '2,20p' "$0"
    exit 2
    ;;
esac
