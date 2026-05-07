#!/usr/bin/env bash
set -euo pipefail

LOG_DIR="${LOG_DIR:-/logs}"
SHARED_DIR="${SHARED_DIR:-/shared}"
LOG_FILE="${LOG_DIR}/evcc.log"
SCENARIO_ID="${SCENARIO_ID:-baseline}"
SCENARIO_TYPE="${SCENARIO_TYPE:-baseline}"

mkdir -p "${LOG_DIR}" "${SHARED_DIR}"

log_event() {
  local event_name="$1"
  shift || true
  printf 'timestamp_iso=%s timestamp_epoch=%s event=%s scenario_id=%s scenario_type=%s %s\n' \
    "$(date -u +"%Y-%m-%dT%H:%M:%S.%3NZ")" \
    "$(date +%s.%3N)" \
    "${event_name}" \
    "${SCENARIO_ID}" \
    "${SCENARIO_TYPE}" \
    "$*" >> "${LOG_FILE}"
}

if [[ "${RUN_EVCC:-0}" != "1" ]]; then
  log_event "evcc_entrypoint_disabled" "message=RUN_EVCC_0"
  exec sleep infinity
fi

if [[ "${AUTO_START_SCENARIO:-0}" != "1" ]]; then
  log_event "evcc_waiting_for_scenario_start" "marker=${SHARED_DIR}/scenario_start.json"
  until [[ -f "${SHARED_DIR}/scenario_start.json" ]]; do
    sleep 1
  done
  log_event "evcc_scenario_start_observed" "marker=${SHARED_DIR}/scenario_start.json"
fi

if [[ -f "${SHARED_DIR}/scenario_start.json" ]]; then
  SCENARIO_START_EPOCH="$(python3 - <<'PY' "${SHARED_DIR}/scenario_start.json"
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
payload = json.loads(path.read_text(encoding="utf-8"))
print(payload.get("timestamp_epoch", ""))
PY
)"
  if [[ -n "${SCENARIO_START_EPOCH}" ]]; then
    export SCENARIO_START_EPOCH
    if [[ -n "${SCENARIO_DURATION_SEC:-}" ]]; then
      SCENARIO_END_EPOCH="$(python3 - <<'PY' "${SCENARIO_START_EPOCH}" "${SCENARIO_DURATION_SEC}"
import sys

print(f"{float(sys.argv[1]) + float(sys.argv[2]):.6f}")
PY
)"
      export SCENARIO_END_EPOCH
      STOP_LEAD="${ISO15118_STOP_LEAD_SEC:-10}"
      SCENARIO_STOP_DEADLINE_EPOCH="$(python3 - <<'PY' "${SCENARIO_END_EPOCH}" "${STOP_LEAD}"
import sys

print(f"{float(sys.argv[1]) - float(sys.argv[2]):.6f}")
PY
)"
      export SCENARIO_STOP_DEADLINE_EPOCH
      log_event \
        "evcc_stop_deadline_computed" \
        "scenario_start_epoch=${SCENARIO_START_EPOCH} scenario_end_epoch=${SCENARIO_END_EPOCH} stop_deadline_epoch=${SCENARIO_STOP_DEADLINE_EPOCH}"
    fi
  fi
fi

export SCENARIO_STOP_MARKER="${SCENARIO_STOP_MARKER:-${SHARED_DIR}/scenario_stop.json}"

exec /app/evcc_launcher.sh
