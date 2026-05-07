#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${PROJECT_DIR}"

TEST_CASE_ID="${TEST_CASE_ID:-tc001}"
SEED="${SEED:-42}"
SCENARIO_ID="${SCENARIO_ID:-${TEST_CASE_ID}_seed${SEED}}"
SCENARIO_TYPE_MODE="${SCENARIO_TYPE_MODE:-random}"
SLOTS_PER_SCENARIO="${SLOTS_PER_SCENARIO:-10}"
BENIGN_SLOTS="${BENIGN_SLOTS:-5}"
ATTACK_SLOTS="${ATTACK_SLOTS:-5}"
SLOT_LENGTH_SEC="${SLOT_LENGTH_SEC:-60}"
ATTACK_START_OFFSET_SEC="${ATTACK_START_OFFSET_SEC:-5}"
GUARD_INTERVAL_SEC="${GUARD_INTERVAL_SEC:-5}"
HEARTBEAT_INTERVAL_SEC="${HEARTBEAT_INTERVAL_SEC:-30}"
ISO15118_STOP_LEAD_SEC="${ISO15118_STOP_LEAD_SEC:-10}"
PRESTART_GRACE_SEC="${PRESTART_GRACE_SEC:-30}"
CAPTURE_GRACE_SEC="${CAPTURE_GRACE_SEC:-5}"
MEASUREMENT_START_GRACE_SEC="${MEASUREMENT_START_GRACE_SEC:-1}"
POST_SCENARIO_WAIT_SEC="${POST_SCENARIO_WAIT_SEC:-30}"
TARGET_IP="${TARGET_IP:-172.28.240.10}"
TARGET_PORT="${TARGET_PORT:-9000}"
SCAN_PORTS="${SCAN_PORTS:-22,53,80,443,8080,8443,9000,15118}"
LAB_SUBNET="${LAB_SUBNET:-172.28.240.0/24}"
PACKET_RATE_PER_SEC="${PACKET_RATE_PER_SEC:-10}"
PACKET_INTERVAL_MS="${PACKET_INTERVAL_MS:-100}"
SLOWLORIS_CONNECTIONS="${SLOWLORIS_CONNECTIONS:-20}"
MAX_ATTACK_DURATION_SEC="${MAX_ATTACK_DURATION_SEC:-60}"
MAX_PACKET_COUNT="${MAX_PACKET_COUNT:-10000}"
RECON_MIN_SEC="${RECON_MIN_SEC:-20}"
RECON_MAX_SEC="${RECON_MAX_SEC:-40}"
DOS_MIN_SEC="${DOS_MIN_SEC:-10}"
DOS_MAX_SEC="${DOS_MAX_SEC:-20}"
SLOWLORIS_MIN_SEC="${SLOWLORIS_MIN_SEC:-45}"
SLOWLORIS_MAX_SEC="${SLOWLORIS_MAX_SEC:-60}"
EXECUTE_ATTACKS="${EXECUTE_ATTACKS:-0}"

RUN_TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
RUN_ARCHIVE_DIR="runs/${SCENARIO_ID}-${RUN_TIMESTAMP}"
PLAN_PATH="shared/attack_plan.json"
SCENARIO_NAME="${SCENARIO_ID}"
PCAP_FILE="pcaps/${SCENARIO_NAME}_evse.pcap"
TIMING_LOG="logs/${SCENARIO_NAME}_timing.log"
VALIDATION_REPORT_PATH="${RUN_ARCHIVE_DIR}/validation_report.txt"
CAPTURE_PID=""
SCHEDULE_PID=""
STOP_MARKER_PID=""
END_MARKER_PID=""

compose() {
  local files=()
  if [[ "${USE_ISO_HOST_COMPOSE:-0}" == "1" ]]; then
    files+=("-f" "docker-compose.iso-host.yml")
  else
    files+=("-f" "docker-compose.yml")
  fi
  docker compose "${files[@]}" "$@"
}

compose_file_arg() {
  if [[ "${USE_ISO_HOST_COMPOSE:-0}" == "1" ]]; then
    printf '%s\n' "docker-compose.iso-host.yml"
  else
    printf '%s\n' "docker-compose.yml"
  fi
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

wait_for_marker_scenario() {
  local path="$1"
  local scenario_id="$2"
  local min_timestamp_epoch="$3"
  local timeout_sec="$4"
  local started_at
  started_at="$(date +%s)"
  while true; do
    if [[ -f "${path}" ]] && python3 - "${path}" "${scenario_id}" "${min_timestamp_epoch}" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
expected_scenario_id = sys.argv[2]
min_timestamp = float(sys.argv[3])
try:
    payload = json.loads(path.read_text())
except Exception:
    raise SystemExit(1)
if payload.get("scenario_id") != expected_scenario_id:
    raise SystemExit(1)
try:
    marker_ts = float(payload.get("timestamp_epoch"))
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if marker_ts >= min_timestamp else 1)
PY
    then
      return 0
    fi
    if (( "$(date +%s)" - started_at >= timeout_sec )); then
      printf 'Timed out waiting for %s for scenario %s\n' "${path}" "${scenario_id}" >&2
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

json_field() {
  local field="$1"
  python3 - <<PY
import json
from pathlib import Path
plan = json.loads(Path("${PLAN_PATH}").read_text())
print(plan["${field}"])
PY
}

cleanup() {
  for pid in "${SCHEDULE_PID}" "${STOP_MARKER_PID}" "${END_MARKER_PID}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
    fi
  done
  if [[ -n "${CAPTURE_PID}" ]] && kill -0 "${CAPTURE_PID}" 2>/dev/null; then
    stop_capture
    wait "${CAPTURE_PID}" 2>/dev/null || true
  fi
  compose down --remove-orphans >/dev/null 2>&1 || true
}

trap cleanup EXIT

mkdir -p logs/attacker
rm -f \
  shared/evse_boot_accepted \
  shared/evse_ready_for_capture \
  shared/start_scenario \
  shared/scenario_start.json \
  shared/scenario_stop.json \
  shared/scenario_end.json \
  "${PLAN_PATH}" \
  "${PCAP_FILE}" \
  logs/csms/csms_ocpp.jsonl \
  logs/evse/evse_ocpp.jsonl \
  logs/evse/evse_scenario.jsonl \
  logs/evse/secc.log \
  logs/evcc/evcc.log \
  logs/attacker/attack_results.jsonl \
  "${TIMING_LOG}"

PLAN_FLAGS=()
if [[ "${EXECUTE_ATTACKS}" == "1" ]]; then
  PLAN_FLAGS+=("--execute-attacks")
fi
if [[ -n "${ATTACK_SEQUENCE:-}" ]]; then
  PLAN_FLAGS+=("--attack-sequence" "${ATTACK_SEQUENCE}")
fi
if [[ -n "${BENIGN_SEQUENCE:-}" ]]; then
  PLAN_FLAGS+=("--benign-sequence" "${BENIGN_SEQUENCE}")
fi

python3 scripts/generate_attack_plan.py \
  --seed "${SEED}" \
  --test-case-id "${TEST_CASE_ID}" \
  --scenario-id "${SCENARIO_ID}" \
  --scenario-type "${SCENARIO_TYPE_MODE}" \
  --slots-per-scenario "${SLOTS_PER_SCENARIO}" \
  --benign-slots "${BENIGN_SLOTS}" \
  --attack-slots "${ATTACK_SLOTS}" \
  --slot-length-sec "${SLOT_LENGTH_SEC}" \
  --attack-start-offset-sec "${ATTACK_START_OFFSET_SEC}" \
  --guard-interval-sec "${GUARD_INTERVAL_SEC}" \
  --recon-min-sec "${RECON_MIN_SEC}" \
  --recon-max-sec "${RECON_MAX_SEC}" \
  --dos-min-sec "${DOS_MIN_SEC}" \
  --dos-max-sec "${DOS_MAX_SEC}" \
  --slowloris-min-sec "${SLOWLORIS_MIN_SEC}" \
  --slowloris-max-sec "${SLOWLORIS_MAX_SEC}" \
  --target-ip "${TARGET_IP}" \
  --target-port "${TARGET_PORT}" \
  --scan-ports "${SCAN_PORTS}" \
  --lab-subnet "${LAB_SUBNET}" \
  --packet-rate-per-sec "${PACKET_RATE_PER_SEC}" \
  --packet-interval-ms "${PACKET_INTERVAL_MS}" \
  --slowloris-connections "${SLOWLORIS_CONNECTIONS}" \
  --max-attack-duration-sec "${MAX_ATTACK_DURATION_SEC}" \
  --max-packet-count "${MAX_PACKET_COUNT}" \
  --output "${PLAN_PATH}" \
  "${PLAN_FLAGS[@]}"

PLAN_SCENARIO_MODE="$(json_field scenario_mode)"
PLAN_SCENARIO_TYPE="$(json_field scenario_type)"
SCENARIO_DURATION_SEC="$(json_field total_duration_sec)"
CAPTURE_TIMEOUT_SEC="$((SCENARIO_DURATION_SEC + PRESTART_GRACE_SEC + POST_SCENARIO_WAIT_SEC + CAPTURE_GRACE_SEC + 60))"

export SCENARIO_ID
export SCENARIO_TYPE="${PLAN_SCENARIO_TYPE}"
export SCENARIO_MODE="${PLAN_SCENARIO_MODE}"
export RUN_EVCC=0
if [[ "${PLAN_SCENARIO_MODE}" == "charging" ]]; then
  export RUN_EVCC=1
fi
export SCENARIO_DURATION_SEC
export ISO15118_STOP_LEAD_SEC
export SCENARIO_STOP_MARKER=/shared/scenario_stop.json
export ENABLE_STATUS_NOTIFICATION=1
export HEARTBEAT_INTERVAL_SEC

if [[ "${PLAN_SCENARIO_MODE}" == "charging" ]]; then
  RUN_BOOT_EPOCH="$(epoch_now)"
  compose up -d csms evse evcc attacker capture-evse
else
  RUN_BOOT_EPOCH="$(epoch_now)"
  compose up -d csms evse attacker capture-evse
fi

wait_for_marker_scenario "shared/evse_boot_accepted" "${SCENARIO_ID}" "${RUN_BOOT_EPOCH}" 180
wait_for_marker_scenario "shared/evse_ready_for_capture" "${SCENARIO_ID}" "${RUN_BOOT_EPOCH}" 180
sleep "${MEASUREMENT_START_GRACE_SEC}"

compose exec -T capture-evse /bin/bash -lc \
  "timeout ${CAPTURE_TIMEOUT_SEC} tcpdump -U -n -i any -w /pcaps/${SCENARIO_NAME}_evse.pcap" &
CAPTURE_PID=$!

wait_for_file "${PCAP_FILE}" 15
CAPTURE_START_EPOCH="$(epoch_now)"
SCENARIO_START_EPOCH="$(python3 scripts/write_marker.py \
  --path shared/scenario_start.json \
  --scenario-id "${SCENARIO_ID}" \
  --scenario-type "${PLAN_SCENARIO_TYPE}" \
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
printf 'capture_start_epoch=%s scenario_start_epoch=%s scenario_stop_epoch=%s scenario_end_epoch=%s seed=%s test_case_id=%s execute_attacks=%s\n' \
  "${CAPTURE_START_EPOCH}" \
  "${SCENARIO_START_EPOCH}" \
  "${SCENARIO_STOP_EPOCH}" \
  "${SCENARIO_END_EPOCH}" \
  "${SEED}" \
  "${TEST_CASE_ID}" \
  "${EXECUTE_ATTACKS}" >> "${TIMING_LOG}"

wait_for_log_pattern "logs/evse/evse_scenario.jsonl" "scenario_measurement_started" 20

if [[ "${PLAN_SCENARIO_MODE}" == "charging" ]]; then
  python3 scripts/write_marker.py \
    --path shared/scenario_stop.json \
    --scenario-id "${SCENARIO_ID}" \
    --scenario-type "${PLAN_SCENARIO_TYPE}" \
    --role transition \
    --wait-until-epoch "${SCENARIO_STOP_EPOCH}" >/dev/null &
  STOP_MARKER_PID=$!
fi
python3 scripts/write_marker.py \
  --path shared/scenario_end.json \
  --scenario-id "${SCENARIO_ID}" \
  --scenario-type "${PLAN_SCENARIO_TYPE}" \
  --role evaluate \
  --wait-until-epoch "${SCENARIO_END_EPOCH}" >/dev/null &
END_MARKER_PID=$!

SCHEDULE_FLAGS=()
if [[ "${EXECUTE_ATTACKS}" == "1" ]]; then
  SCHEDULE_FLAGS+=("--execute-attacks")
fi
python3 scripts/run_attack_schedule.py \
  --plan "${PLAN_PATH}" \
  --scenario-start-epoch "${SCENARIO_START_EPOCH}" \
  --compose-file "$(compose_file_arg)" \
  "${SCHEDULE_FLAGS[@]}" &
SCHEDULE_PID=$!

set +e
wait "${SCHEDULE_PID}"
SCHEDULE_STATUS=$?
SCHEDULE_PID=""
set -e

if [[ -n "${STOP_MARKER_PID}" ]]; then
  wait "${STOP_MARKER_PID}" || true
  STOP_MARKER_PID=""
fi
wait "${END_MARKER_PID}" || true
END_MARKER_PID=""

wait_for_log_pattern "logs/evse/evse_scenario.jsonl" "scenario_measurement_completed" "${POST_SCENARIO_WAIT_SEC}"
if [[ "${PLAN_SCENARIO_MODE}" == "charging" ]]; then
  wait_for_log_pattern "logs/evse/evse_ocpp.jsonl" "StopTransaction" "${POST_SCENARIO_WAIT_SEC}"
fi

sleep "${CAPTURE_GRACE_SEC}"
CAPTURE_END_EPOCH="$(epoch_now)"
stop_capture
set +e
wait "${CAPTURE_PID}"
CAPTURE_STATUS=$?
CAPTURE_PID=""
set -e

if [[ "${SCHEDULE_STATUS}" -ne 0 ]]; then
  printf 'Attack schedule failed with exit code %s\n' "${SCHEDULE_STATUS}" >&2
  exit "${SCHEDULE_STATUS}"
fi
if [[ "${CAPTURE_STATUS}" -ne 0 && "${CAPTURE_STATUS}" -ne 124 && "${CAPTURE_STATUS}" -ne 130 && "${CAPTURE_STATUS}" -ne 143 ]]; then
  printf 'Capture command failed with exit code %s\n' "${CAPTURE_STATUS}" >&2
  exit "${CAPTURE_STATUS}"
fi

python3 scripts/postprocess_attack_scenario.py \
  --plan "${PLAN_PATH}" \
  --pcap-file "${PCAP_FILE}" \
  --capture-point evse \
  --interface any \
  --capture-start-epoch "${CAPTURE_START_EPOCH}" \
  --capture-end-epoch "${CAPTURE_END_EPOCH}" \
  --heartbeat-interval-sec "${HEARTBEAT_INTERVAL_SEC}"

python3 scripts/archive_run.py \
  --scenario-id "${SCENARIO_ID}" \
  --scenario-type "${PLAN_SCENARIO_TYPE}" \
  --run-dir "${RUN_ARCHIVE_DIR}" \
  --pcap-file "${PCAP_FILE}" \
  --timing-log "${TIMING_LOG}" >/dev/null

bash scripts/validate_outputs.sh "${SCENARIO_ID}" "${RUN_ARCHIVE_DIR}" | tee "${VALIDATION_REPORT_PATH}"

printf 'Seeded attack dataset complete: %s, archived run in %s\n' \
  "${PCAP_FILE}" \
  "${RUN_ARCHIVE_DIR}"
