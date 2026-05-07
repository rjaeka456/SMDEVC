#!/usr/bin/env bash
set -euo pipefail

LOG_DIR="${LOG_DIR:-/logs}"
mkdir -p "${LOG_DIR}" "${SHARED_DIR:-/shared}"

declare -a CHILD_PIDS=()
SECC_PID=""
EVSE_PID=""

terminate_children() {
  local pid
  for pid in "${CHILD_PIDS[@]:-}"; do
    if kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
    fi
  done
  wait || true
}

trap terminate_children TERM INT

if [[ "${ENABLE_SECC:-1}" == "1" ]]; then
  /app/secc_launcher.sh &
  SECC_PID="$!"
  CHILD_PIDS+=("${SECC_PID}")
fi

python3 /app/evse_client.py &
EVSE_PID="$!"
CHILD_PIDS+=("${EVSE_PID}")

wait "${EVSE_PID}"
status=$?

terminate_children
exit "${status}"
