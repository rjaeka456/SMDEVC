#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${PROJECT_DIR}"

SCENARIO_NAME="charging"
SCENARIO_ID="charging"
SCENARIO_TYPE="charging"
SCENARIO_DURATION_SEC="${SCENARIO_DURATION_SEC:-600}"
HEARTBEAT_INTERVAL_SEC="${HEARTBEAT_INTERVAL_SEC:-30}"
ISO15118_STOP_LEAD_SEC="${ISO15118_STOP_LEAD_SEC:-10}"
PRESTART_GRACE_SEC="${PRESTART_GRACE_SEC:-30}"
CAPTURE_GRACE_SEC="${CAPTURE_GRACE_SEC:-5}"
POST_SCENARIO_WAIT_SEC="${POST_SCENARIO_WAIT_SEC:-30}"
CAPTURE_TIMEOUT_SEC="$((SCENARIO_DURATION_SEC + PRESTART_GRACE_SEC + POST_SCENARIO_WAIT_SEC + CAPTURE_GRACE_SEC + 60))"
CAPTURE_PID=""
STOP_MARKER_PID=""
END_MARKER_PID=""
SCENARIO_START_EPOCH=""
SCENARIO_STOP_EPOCH=""
SCENARIO_END_EPOCH=""
TIMING_LOG="logs/${SCENARIO_NAME}_timing.log"
RUN_TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
RUN_ARCHIVE_DIR="runs/${SCENARIO_ID}-${RUN_TIMESTAMP}"
VALIDATION_REPORT_PATH="${RUN_ARCHIVE_DIR}/validation_report.txt"

compose() {
  local files=()
  if [[ "${USE_ISO_HOST_COMPOSE:-0}" == "1" ]]; then
    files+=("-f" "docker-compose.iso-host.yml")
  else
    files+=("-f" "docker-compose.yml")
  fi
  docker compose "${files[@]}" "$@"
}

wait_for_file() {
  local path="$1"
  local timeout_sec="$2"
  local started_at
  started_at="$(date +%s)"
  while [[ ! -f "${path}" ]]; do
    if (( "$(date +%s)" - started_at >= timeout_sec )); then
      printf 'Timed out waiting for %s\n' "${path}" >&2
      return 1
    fi
    sleep 1
  done
}

wait_for_log_pattern() {
  local path="$1"
  local pattern="$2"
  local timeout_sec="$3"
  local started_at
  started_at="$(date +%s)"
  while true; do
    if [[ -f "${path}" ]] && grep -q "${pattern}" "${path}"; then
      return 0
    fi
    if (( "$(date +%s)" - started_at >= timeout_sec )); then
      printf 'Timed out waiting for pattern %s in %s\n' "${pattern}" "${path}" >&2
      return 1
    fi
    sleep 1
  done
}

epoch_now() {
  python3 - <<'PY'
import time
print(f"{time.time():.6f}")
PY
}

stop_capture() {
  compose exec -T capture-evse /bin/bash -lc 'pkill -INT tcpdump >/dev/null 2>&1 || true' >/dev/null 2>&1 || true
}

cleanup() {
  if [[ -n "${STOP_MARKER_PID}" ]] && kill -0 "${STOP_MARKER_PID}" 2>/dev/null; then
    kill "${STOP_MARKER_PID}" 2>/dev/null || true
  fi
  if [[ -n "${END_MARKER_PID}" ]] && kill -0 "${END_MARKER_PID}" 2>/dev/null; then
    kill "${END_MARKER_PID}" 2>/dev/null || true
  fi
  if [[ -n "${CAPTURE_PID}" ]] && kill -0 "${CAPTURE_PID}" 2>/dev/null; then
    stop_capture
    wait "${CAPTURE_PID}" 2>/dev/null || true
  fi
  compose down --remove-orphans >/dev/null 2>&1 || true
}

trap cleanup EXIT

rm -f \
  shared/evse_boot_accepted \
  shared/evse_ready_for_capture \
  shared/start_scenario \
  shared/scenario_start.json \
  shared/scenario_stop.json \
  shared/scenario_end.json \
  "pcaps/${SCENARIO_NAME}_evse.pcap" \
  logs/csms/csms_ocpp.jsonl \
  logs/evse/evse_ocpp.jsonl \
  logs/evse/evse_scenario.jsonl \
  logs/evse/secc.log \
  logs/evcc/evcc.log \
  "${TIMING_LOG}"

export SCENARIO_ID
export SCENARIO_TYPE
export SCENARIO_MODE=charging
export RUN_EVCC=1
export SCENARIO_DURATION_SEC
export ISO15118_STOP_LEAD_SEC
export SCENARIO_STOP_MARKER=/shared/scenario_stop.json
export ENABLE_STATUS_NOTIFICATION=1
export HEARTBEAT_INTERVAL_SEC

compose up -d csms evse evcc capture-evse

wait_for_file "shared/evse_ready_for_capture" 180

compose exec -T capture-evse /bin/bash -lc \
  "timeout ${CAPTURE_TIMEOUT_SEC} tcpdump -U -n -i any -w /pcaps/${SCENARIO_NAME}_evse.pcap" &
CAPTURE_PID=$!

wait_for_file "pcaps/${SCENARIO_NAME}_evse.pcap" 15
CAPTURE_START_EPOCH="$(epoch_now)"
SCENARIO_START_EPOCH="$(python3 scripts/write_marker.py \
  --path shared/scenario_start.json \
  --scenario-id "${SCENARIO_ID}" \
  --scenario-type "${SCENARIO_TYPE}" \
  --role evaluate)"
touch shared/start_scenario
SCENARIO_END_EPOCH="$(python3 - <<PY
start_epoch = float(${SCENARIO_START_EPOCH})
duration_sec = float(${SCENARIO_DURATION_SEC})
print(f"{start_epoch + duration_sec:.6f}")
PY
)"
SCENARIO_STOP_EPOCH="$(python3 - <<PY
end_epoch = float(${SCENARIO_END_EPOCH})
stop_lead_sec = float(${ISO15118_STOP_LEAD_SEC})
print(f"{end_epoch - stop_lead_sec:.6f}")
PY
)"
printf 'capture_start_epoch=%s scenario_start_epoch=%s scenario_stop_epoch=%s scenario_end_epoch=%s\n' \
  "${CAPTURE_START_EPOCH}" \
  "${SCENARIO_START_EPOCH}" \
  "${SCENARIO_STOP_EPOCH}" \
  "${SCENARIO_END_EPOCH}" >> "${TIMING_LOG}"
wait_for_log_pattern "logs/evse/evse_scenario.jsonl" "scenario_measurement_started" 20
python3 scripts/write_marker.py \
  --path shared/scenario_stop.json \
  --scenario-id "${SCENARIO_ID}" \
  --scenario-type "${SCENARIO_TYPE}" \
  --role transition \
  --wait-until-epoch "${SCENARIO_STOP_EPOCH}" >/dev/null &
STOP_MARKER_PID=$!
python3 scripts/write_marker.py \
  --path shared/scenario_end.json \
  --scenario-id "${SCENARIO_ID}" \
  --scenario-type "${SCENARIO_TYPE}" \
  --role evaluate \
  --wait-until-epoch "${SCENARIO_END_EPOCH}" >/dev/null &
END_MARKER_PID=$!

wait "${STOP_MARKER_PID}" || true
wait "${END_MARKER_PID}" || true
STOP_MARKER_PID=""
END_MARKER_PID=""
wait_for_log_pattern "logs/evse/evse_scenario.jsonl" "scenario_measurement_completed" "${POST_SCENARIO_WAIT_SEC}"
wait_for_log_pattern "logs/evse/evse_ocpp.jsonl" "StopTransaction" "${POST_SCENARIO_WAIT_SEC}"

sleep "${CAPTURE_GRACE_SEC}"
CAPTURE_END_EPOCH="$(epoch_now)"
stop_capture
set +e
wait "${CAPTURE_PID}"
CAPTURE_STATUS=$?
CAPTURE_PID=""
set -e

if [[ "${CAPTURE_STATUS}" -ne 0 && "${CAPTURE_STATUS}" -ne 124 && "${CAPTURE_STATUS}" -ne 130 && "${CAPTURE_STATUS}" -ne 143 ]]; then
  printf 'Capture command failed with exit code %s\n' "${CAPTURE_STATUS}" >&2
  exit "${CAPTURE_STATUS}"
fi

python3 scripts/postprocess_scenario.py \
  --scenario-id "${SCENARIO_ID}" \
  --scenario-type "${SCENARIO_TYPE}" \
  --pcap-file "pcaps/${SCENARIO_NAME}_evse.pcap" \
  --capture-point evse \
  --interface any \
  --capture-start-epoch "${CAPTURE_START_EPOCH}" \
  --capture-end-epoch "${CAPTURE_END_EPOCH}" \
  --heartbeat-interval-sec "${HEARTBEAT_INTERVAL_SEC}"

python3 scripts/archive_run.py \
  --scenario-id "${SCENARIO_ID}" \
  --scenario-type "${SCENARIO_TYPE}" \
  --run-dir "${RUN_ARCHIVE_DIR}" \
  --pcap-file "pcaps/${SCENARIO_NAME}_evse.pcap" \
  --timing-log "${TIMING_LOG}" >/dev/null

bash scripts/validate_outputs.sh "${SCENARIO_ID}" "${RUN_ARCHIVE_DIR}" | tee "${VALIDATION_REPORT_PATH}"

printf 'Charging capture complete: %s, labels in %s, archived run in %s\n' \
  "pcaps/${SCENARIO_NAME}_evse.pcap" \
  "labels/" \
  "${RUN_ARCHIVE_DIR}"
