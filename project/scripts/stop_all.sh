#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${PROJECT_DIR}"

compose() {
  local files=()
  if [[ "${USE_ISO_HOST_COMPOSE:-0}" == "1" ]]; then
    files+=("-f" "docker-compose.iso-host.yml")
  else
    files+=("-f" "docker-compose.yml")
  fi
  docker compose "${files[@]}" "$@"
}

compose down --remove-orphans
