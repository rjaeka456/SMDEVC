#!/usr/bin/env bash
set -euo pipefail

LOG_DIR="${LOG_DIR:-/logs}"
LOG_FILE="${LOG_DIR}/secc.log"
ISO15118_REPO_DIR="${ISO15118_REPO_DIR:-/opt/ext-switchev-iso15118}"
REQUESTED_INTERFACE="${ISO15118_INTERFACE:-${NETWORK_INTERFACE:-eth1}}"
SCENARIO_ID="${SCENARIO_ID:-baseline}"
SCENARIO_TYPE="${SCENARIO_TYPE:-baseline}"

mkdir -p "${LOG_DIR}"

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

detect_interface() {
  local requested="$1"
  if [[ -n "${requested}" ]] && ip link show dev "${requested}" >/dev/null 2>&1; then
    if ip -6 addr show dev "${requested}" | grep -q "inet6 "; then
      printf '%s\n' "${requested}"
      return 0
    fi
  fi

  local detected
  detected="$(ip -o -6 addr show scope link | awk '$2 != "lo" {print $2; exit}')"
  if [[ -z "${detected}" ]]; then
    detected="$(ip -o -6 addr show | awk '$2 != "lo" {print $2; exit}')"
  fi
  if [[ -n "${detected}" ]]; then
    printf '%s\n' "${detected}"
    return 0
  fi

  printf '%s\n' "${requested}"
}

if [[ "${ENABLE_SECC:-1}" != "1" ]]; then
  log_event "secc_disabled" "message=ENABLE_SECC_0"
  exit 0
fi

INTERFACE="$(detect_interface "${REQUESTED_INTERFACE}")"
if [[ "${INTERFACE}" != "${REQUESTED_INTERFACE}" ]]; then
  log_event "secc_interface_selected" "requested=${REQUESTED_INTERFACE} selected=${INTERFACE}"
fi

cd "${ISO15118_REPO_DIR}"

export NETWORK_INTERFACE="${INTERFACE}"
export ISO15118_INTERFACE="${INTERFACE}"
export PKI_PATH="${PKI_PATH:-${ISO15118_REPO_DIR}/iso15118/shared/pki}"
export EVCC_CONFIG_PATH="${EVCC_CONFIG_PATH:-iso15118/shared/examples/evcc/iso15118_2/evcc_config_eim_ac.json}"
export LOG_LEVEL="${LOG_LEVEL:-DEBUG}"
export MESSAGE_LOG_JSON="${MESSAGE_LOG_JSON:-True}"
export MESSAGE_LOG_EXI="${MESSAGE_LOG_EXI:-False}"

cat > .env <<EOF
NETWORK_INTERFACE=${NETWORK_INTERFACE}
PKI_PATH=${PKI_PATH}
EVCC_CONFIG_PATH=${EVCC_CONFIG_PATH}
LOG_LEVEL=${LOG_LEVEL}
MESSAGE_LOG_JSON=${MESSAGE_LOG_JSON}
MESSAGE_LOG_EXI=${MESSAGE_LOG_EXI}
EOF

if [[ -n "${SECC_CMD:-}" ]]; then
  CMD="${SECC_CMD}"
elif [[ -f "iso15118/secc/main.py" ]]; then
  CMD="poetry run python iso15118/secc/main.py"
else
  CMD="poetry run python iso15118/secc/start_secc.py"
fi

log_event "secc_launcher_ready" "interface=${INTERFACE} cmd=${CMD}"

exec /bin/bash -lc "${CMD}" >> "${LOG_FILE}" 2>&1
