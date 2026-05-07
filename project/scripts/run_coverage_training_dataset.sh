#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${PROJECT_DIR}"

COVERAGE_SLOT_LENGTH_SEC="${COVERAGE_SLOT_LENGTH_SEC:-30}"
COVERAGE_ATTACK_DURATION_SEC="${COVERAGE_ATTACK_DURATION_SEC:-20}"
COVERAGE_REPEAT_START="${COVERAGE_REPEAT_START:-1}"
COVERAGE_REPEAT_END="${COVERAGE_REPEAT_END:-1}"
EXECUTE_ATTACKS="${EXECUTE_ATTACKS:-1}"
TEST_CASE_ID="${TEST_CASE_ID:-tc001_coverage}"

run_profile() {
  local split="$1"
  local index="$2"
  local base_seed="$3"
  local mode="$4"
  local attacks="$5"
  local benign="$6"
  local repeat suffix seed scenario_id

  for repeat in $(seq "${COVERAGE_REPEAT_START}" "${COVERAGE_REPEAT_END}"); do
    suffix=""
    if [[ "${repeat}" -gt 1 ]]; then
      suffix="_r$(printf '%02d' "${repeat}")"
    fi
    seed=$((base_seed + (repeat - 1) * 1000))
    scenario_id="tc001_cov_${split}${index}${suffix}"

    printf '=== coverage %s %s repeat %s start %s ===\n' "${split}" "${index}" "${repeat}" "$(date -Is)"
    EXECUTE_ATTACKS="${EXECUTE_ATTACKS}" \
    TEST_CASE_ID="${TEST_CASE_ID}" \
    SEED="${seed}" \
    SCENARIO_ID="${scenario_id}" \
    SCENARIO_TYPE_MODE="${mode}" \
    ATTACK_SEQUENCE="${attacks}" \
    BENIGN_SEQUENCE="${benign}" \
    SLOT_LENGTH_SEC="${COVERAGE_SLOT_LENGTH_SEC}" \
    RECON_MIN_SEC="${COVERAGE_ATTACK_DURATION_SEC}" \
    RECON_MAX_SEC="${COVERAGE_ATTACK_DURATION_SEC}" \
    DOS_MIN_SEC="${COVERAGE_ATTACK_DURATION_SEC}" \
    DOS_MAX_SEC="${COVERAGE_ATTACK_DURATION_SEC}" \
    SLOWLORIS_MIN_SEC="${COVERAGE_ATTACK_DURATION_SEC}" \
    SLOWLORIS_MAX_SEC="${COVERAGE_ATTACK_DURATION_SEC}" \
    bash scripts/run_seeded_attack_dataset.sh
    printf '=== coverage %s %s repeat %s done %s ===\n' "${split}" "${index}" "${repeat}" "$(date -Is)"
  done
}

# Each profile keeps the original 10-slot / 5-benign / 5-attack structure.
# Across train01-train03 and val01-val03, all 14 attacks and all 8
# mode-aware benign conditions appear at least once.
run_profile "train" "01" "1101" "idle" \
  "tcp-port-scan,service-version-detection,os-fingerprinting,udp-flood,icmp-flood" \
  "normal-idle,heartbeat,benign-delay,benign-jitter,normal-idle"

run_profile "train" "02" "1102" "charging" \
  "aggressive-scan,syn-stealth-scan,pshack-flood,icmp-fragmentation,tcp-flood" \
  "normal-charging,normal-meter-values,benign-delay,benign-jitter,normal-charging"

run_profile "train" "03" "1103" "idle" \
  "vulnerability-scan,slowloris-scan,syn-flood,synonymousIP-flood,udp-flood" \
  "heartbeat,benign-delay,benign-jitter,normal-idle,heartbeat"

run_profile "val" "01" "2101" "charging" \
  "tcp-port-scan,service-version-detection,udp-flood,icmp-flood,pshack-flood" \
  "normal-charging,normal-meter-values,benign-delay,benign-jitter,normal-meter-values"

run_profile "val" "02" "2102" "idle" \
  "os-fingerprinting,aggressive-scan,syn-stealth-scan,icmp-fragmentation,tcp-flood" \
  "normal-idle,heartbeat,benign-delay,benign-jitter,normal-idle"

run_profile "val" "03" "2103" "charging" \
  "vulnerability-scan,slowloris-scan,syn-flood,synonymousIP-flood,udp-flood" \
  "normal-charging,normal-meter-values,benign-delay,benign-jitter,benign-delay"
