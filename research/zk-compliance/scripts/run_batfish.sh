#!/usr/bin/env bash
# Pinned Batfish launcher for zkNetAudit independent oracle
# Engine: batfish/allinone@sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c (2026.08.27.3685)
# pybatfish: 2026.9.17.3748

set -euo pipefail

IMAGE="batfish/allinone@sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c"
CONTAINER_NAME="batfish"

case "${1:-start}" in
  start)
    if docker ps --filter "name=${CONTAINER_NAME}" --format '{{.Names}}' | grep -q "^${CONTAINER_NAME}$"; then
      echo "Batfish container '${CONTAINER_NAME}' is already running."
    else
      echo "Starting Batfish container (${IMAGE})..."
      docker run -d --rm \
        --name "${CONTAINER_NAME}" \
        -p 8888:8888 \
        -p 9996:9996 \
        -p 9997:9997 \
        "${IMAGE}"
      echo "Waiting for Batfish service to become ready..."
      until curl -s "http://localhost:9996/v2/version" >/dev/null 2>&1 || curl -s "http://localhost:9997" >/dev/null 2>&1; do
        sleep 1
      done
      echo "Batfish is ready."
    fi
    ;;
  stop)
    echo "Stopping Batfish container..."
    docker stop "${CONTAINER_NAME}" || true
    ;;
  status)
    docker ps --filter "name=${CONTAINER_NAME}"
    ;;
  *)
    echo "Usage: $0 {start|stop|status}"
    exit 1
    ;;
esac
