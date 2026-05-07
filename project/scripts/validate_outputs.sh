#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${PROJECT_DIR}"

SCENARIO_FILTER="${1:-all}"
ARTIFACT_ROOT_RAW="${2:-${PROJECT_DIR}}"
ARTIFACT_ROOT="$(cd "${ARTIFACT_ROOT_RAW}" && pwd)"
HEARTBEAT_INTERVAL_SEC="${HEARTBEAT_INTERVAL_SEC:-30}"

python3 - <<'PY' "${PROJECT_DIR}" "${SCENARIO_FILTER}" "${HEARTBEAT_INTERVAL_SEC}" "${ARTIFACT_ROOT}"
import csv
import json
import re
import sys
from pathlib import Path


project_dir = Path(sys.argv[1])
scenario_filter = sys.argv[2]
heartbeat_interval_sec = max(1, int(sys.argv[3]))
artifact_root = Path(sys.argv[4])

labels_dir = artifact_root / "labels"
logs_dir = artifact_root / "logs"
CAPTURE_COVERAGE_TOLERANCE_SEC = 1.0


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists() or path.stat().st_size == 0:
        return []
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists() or path.stat().st_size == 0:
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def event_epoch(row: dict) -> float:
    if row.get("timestamp_epoch") not in (None, ""):
        return float(row["timestamp_epoch"])
    raise ValueError(f"Missing timestamp_epoch in row: {row}")


def require(path: Path, *, nonempty: bool = True) -> None:
    if not path.exists():
        raise AssertionError(f"Missing required file: {path}")
    if nonempty and path.stat().st_size == 0:
        raise AssertionError(f"Required file is empty: {path}")


def validate_capture_coverage(manifest_row: dict) -> dict:
    measurement_start = float(manifest_row["measurement_start_time_epoch"])
    measurement_end = float(manifest_row["measurement_end_time_epoch"])
    capture_start = float(manifest_row["capture_start_time_epoch"])
    capture_end = float(manifest_row["capture_end_time_epoch"])
    if capture_start - measurement_start > CAPTURE_COVERAGE_TOLERANCE_SEC:
        raise AssertionError(
            f"PCAP capture starts after measurement window: capture_start={capture_start:.6f}, measurement_start={measurement_start:.6f}"
        )
    if measurement_end - capture_end > CAPTURE_COVERAGE_TOLERANCE_SEC:
        raise AssertionError(
            f"PCAP capture ends before measurement window: capture_end={capture_end:.6f}, measurement_end={measurement_end:.6f}"
        )
    return {
        "capture_duration_sec": max(0.0, capture_end - capture_start),
        "capture_start_margin_sec": measurement_start - capture_start,
        "capture_end_margin_sec": capture_end - measurement_end,
    }


def scenario_ids_present() -> list[str]:
    manifest_rows = read_csv_rows(labels_dir / "scenario_manifest.csv")
    ids = []
    for row in manifest_rows:
        scenario_id = row.get("scenario_id", "").strip()
        if scenario_id and scenario_id not in ids:
            ids.append(scenario_id)
    return ids


def validate_idle(manifest_row: dict) -> dict:
    measurement_start = float(manifest_row["measurement_start_time_epoch"])
    measurement_end = float(manifest_row["measurement_end_time_epoch"])
    duration = max(0.0, measurement_end - measurement_start)
    expected_min_heartbeats = max(1, int(duration // heartbeat_interval_sec))
    capture_coverage = validate_capture_coverage(manifest_row)

    pcap_path = artifact_root / manifest_row["pcap_file"]
    require(pcap_path)
    require(logs_dir / "csms" / "csms_ocpp.jsonl")
    require(logs_dir / "evse" / "evse_ocpp.jsonl")
    require(logs_dir / "evse" / "evse_scenario.jsonl")
    require(logs_dir / "evse" / "secc.log")
    require(labels_dir / "time_windows.csv")
    require(labels_dir / "event_labels.jsonl")
    require(labels_dir / "pcap_index.csv")
    require(labels_dir / "dataset_metadata.json")

    evse_ocpp = read_jsonl(logs_dir / "evse" / "evse_ocpp.jsonl")
    boot_rows = [
        row
        for row in evse_ocpp
        if row.get("direction") == "sent" and row.get("frame_type") == "CALL" and row.get("action") == "BootNotification"
    ]
    if not boot_rows:
        raise AssertionError("Idle scenario is missing BootNotification in EVSE OCPP logs")
    if any(event_epoch(row) >= measurement_start for row in boot_rows):
        raise AssertionError("Idle scenario has BootNotification inside the evaluation window")

    measurement_heartbeats = [
        row
        for row in evse_ocpp
        if row.get("direction") == "sent"
        and row.get("frame_type") == "CALL"
        and row.get("action") == "Heartbeat"
        and measurement_start <= event_epoch(row) <= measurement_end
    ]
    if len(measurement_heartbeats) < expected_min_heartbeats:
        raise AssertionError(
            f"Idle scenario expected at least {expected_min_heartbeats} Heartbeat requests in the measurement window, found {len(measurement_heartbeats)}"
        )

    forbidden_actions = {"StartTransaction", "MeterValues", "StopTransaction"}
    unexpected = [
        row.get("action")
        for row in evse_ocpp
        if row.get("direction") == "sent"
        and row.get("frame_type") == "CALL"
        and row.get("action") in forbidden_actions
        and measurement_start <= event_epoch(row) <= measurement_end
    ]
    if unexpected:
        raise AssertionError(f"Idle scenario contains charging actions inside the measurement window: {sorted(set(unexpected))}")

    return {
        "pcap_file": manifest_row["pcap_file"],
        "heartbeat_count": len(measurement_heartbeats),
        "expected_min_heartbeats": expected_min_heartbeats,
        "measurement_duration_sec": duration,
        **capture_coverage,
    }


def validate_charging(manifest_row: dict) -> dict:
    measurement_start = float(manifest_row["measurement_start_time_epoch"])
    measurement_end = float(manifest_row["measurement_end_time_epoch"])
    capture_coverage = validate_capture_coverage(manifest_row)

    pcap_path = artifact_root / manifest_row["pcap_file"]
    require(pcap_path)
    require(logs_dir / "csms" / "csms_ocpp.jsonl")
    require(logs_dir / "evse" / "evse_ocpp.jsonl")
    require(logs_dir / "evse" / "evse_scenario.jsonl")
    require(logs_dir / "evse" / "secc.log")
    require(logs_dir / "evcc" / "evcc.log")
    require(labels_dir / "time_windows.csv")
    require(labels_dir / "event_labels.jsonl")
    require(labels_dir / "pcap_index.csv")
    require(labels_dir / "dataset_metadata.json")

    evse_ocpp = read_jsonl(logs_dir / "evse" / "evse_ocpp.jsonl")
    boot_rows = [
        row
        for row in evse_ocpp
        if row.get("direction") == "sent" and row.get("frame_type") == "CALL" and row.get("action") == "BootNotification"
    ]
    if not boot_rows:
        raise AssertionError("Charging scenario is missing BootNotification in EVSE OCPP logs")
    if any(event_epoch(row) >= measurement_start for row in boot_rows):
        raise AssertionError("Charging scenario has BootNotification inside the evaluation window")

    sent_call_rows = [
        row
        for row in evse_ocpp
        if row.get("direction") == "sent" and row.get("frame_type") == "CALL" and event_epoch(row) >= measurement_start
    ]
    seen_actions = {row.get("action") for row in sent_call_rows}
    required_actions = {"Heartbeat", "StartTransaction", "MeterValues", "StopTransaction"}
    missing = sorted(required_actions - seen_actions)
    if missing:
        raise AssertionError(f"Charging scenario is missing required OCPP actions: {missing}")

    evcc_text = (logs_dir / "evcc" / "evcc.log").read_text(encoding="utf-8", errors="ignore")
    secc_text = (logs_dir / "evse" / "secc.log").read_text(encoding="utf-8", errors="ignore")
    iso_regex = re.compile(
        r"(sdp|sessionsetup|supportedappprotocol|service discovery|chargeparameterdiscovery|powerdelivery|tcp|udp|launcher_ready)",
        re.IGNORECASE,
    )
    if not (iso_regex.search(evcc_text) or iso_regex.search(secc_text)):
        raise AssertionError("Charging scenario logs do not show attempted or established ISO 15118 communication")

    return {
        "pcap_file": manifest_row["pcap_file"],
        "measurement_duration_sec": max(0.0, measurement_end - measurement_start),
        **capture_coverage,
        "seen_actions": sorted(action for action in seen_actions if action),
        "iso_log_detected": True,
    }


def validate_attack(manifest_row: dict) -> dict:
    measurement_start = float(manifest_row["measurement_start_time_epoch"])
    measurement_end = float(manifest_row["measurement_end_time_epoch"])
    capture_coverage = validate_capture_coverage(manifest_row)

    pcap_path = artifact_root / manifest_row["pcap_file"]
    require(pcap_path)
    require(logs_dir / "csms" / "csms_ocpp.jsonl")
    require(logs_dir / "evse" / "evse_ocpp.jsonl")
    require(logs_dir / "evse" / "evse_scenario.jsonl")
    require(logs_dir / "evse" / "secc.log")
    require(logs_dir / "attacker" / "attack_results.jsonl")
    require(labels_dir / "time_windows.csv")
    require(labels_dir / "event_labels.jsonl")
    require(labels_dir / "pcap_index.csv")
    require(labels_dir / "flow_labels.csv")
    require(labels_dir / "slot_manifest.csv")
    require(labels_dir / "attack_windows.csv")
    require(labels_dir / "transition_windows.csv")
    require(labels_dir / "dataset_metadata.json")

    scenario_id = manifest_row["scenario_id"]
    slot_rows = [row for row in read_csv_rows(labels_dir / "slot_manifest.csv") if row.get("scenario_id") == scenario_id]
    attack_rows = [row for row in read_csv_rows(labels_dir / "attack_windows.csv") if row.get("scenario_id") == scenario_id]
    transition_rows = [row for row in read_csv_rows(labels_dir / "transition_windows.csv") if row.get("scenario_id") == scenario_id]
    if len(slot_rows) != 10:
        raise AssertionError(f"Attack scenario expected 10 slots, found {len(slot_rows)}")
    if len([row for row in slot_rows if row.get("slot_type") == "benign"]) != 5:
        raise AssertionError("Attack scenario does not have exactly 5 benign slots")
    if len([row for row in slot_rows if row.get("slot_type") == "attack"]) != 5:
        raise AssertionError("Attack scenario does not have exactly 5 attack slots")
    if len(attack_rows) != 5:
        raise AssertionError(f"Attack scenario expected 5 active attack windows, found {len(attack_rows)}")

    categories = [row.get("attack_category") for row in attack_rows]
    recon_count = categories.count("Recon")
    dos_count = categories.count("DoS")
    if sorted([recon_count, dos_count]) != [2, 3]:
        raise AssertionError(f"Recon/DoS ratio must be 2:3 or 3:2, found Recon={recon_count}, DoS={dos_count}")
    if not transition_rows:
        raise AssertionError("Attack scenario has no transition windows")

    attack_results = [row for row in read_jsonl(logs_dir / "attacker" / "attack_results.jsonl") if row.get("scenario_id") == scenario_id]
    if len(attack_results) != 5:
        raise AssertionError(f"Expected 5 attack runner results, found {len(attack_results)}")
    if not all(row.get("success") for row in attack_results):
        raise AssertionError("At least one attack runner result did not report success")

    evse_ocpp = read_jsonl(logs_dir / "evse" / "evse_ocpp.jsonl")
    boot_rows = [
        row
        for row in evse_ocpp
        if row.get("direction") == "sent" and row.get("frame_type") == "CALL" and row.get("action") == "BootNotification"
    ]
    if not boot_rows:
        raise AssertionError("Attack scenario is missing BootNotification in EVSE OCPP logs")
    if any(event_epoch(row) >= measurement_start for row in boot_rows):
        raise AssertionError("Attack scenario has BootNotification inside the evaluation window")

    if manifest_row.get("scenario_type") == "attack_charging":
        measurement_actions = {
            row.get("action")
            for row in evse_ocpp
            if row.get("direction") == "sent" and row.get("frame_type") == "CALL" and measurement_start <= event_epoch(row) <= measurement_end
        }
        stop_seen = any(
            row.get("direction") == "sent"
            and row.get("frame_type") == "CALL"
            and row.get("action") == "StopTransaction"
            and measurement_start <= event_epoch(row) <= float(manifest_row["capture_end_time_epoch"])
            for row in evse_ocpp
        )
        required_actions = {"Heartbeat", "StartTransaction", "MeterValues"}
        missing = sorted(required_actions - measurement_actions)
        if not stop_seen:
            missing.append("StopTransaction")
        if missing:
            raise AssertionError(f"Attack charging scenario is missing required OCPP actions: {missing}")

    return {
        "pcap_file": manifest_row["pcap_file"],
        "measurement_duration_sec": max(0.0, measurement_end - measurement_start),
        **capture_coverage,
        "attack_windows": len(attack_rows),
        "transition_windows": len(transition_rows),
        "recon_count": recon_count,
        "dos_count": dos_count,
        "dry_run_count": len([row for row in attack_results if row.get("dry_run")]),
    }


manifest_rows = read_csv_rows(labels_dir / "scenario_manifest.csv")
if not manifest_rows:
    raise SystemExit("FAIL: labels/scenario_manifest.csv is missing or contains no scenario rows")

if scenario_filter == "all":
    selected_rows = manifest_rows
else:
    selected_rows = [
        row
        for row in manifest_rows
        if row.get("scenario_id") == scenario_filter or row.get("scenario_type") == scenario_filter
    ]

if not selected_rows:
    raise SystemExit(f"FAIL: no scenarios matching {scenario_filter!r} are available to validate")

results = []
failures = []
for row in selected_rows:
    scenario_id = row.get("scenario_id", "")
    scenario_type = row.get("scenario_type", "")
    try:
        if scenario_type == "idle_b1":
            summary = validate_idle(row)
        elif scenario_type == "charging":
            summary = validate_charging(row)
        elif scenario_type in {"attack_idle", "attack_charging"}:
            summary = validate_attack(row)
        else:
            raise AssertionError(f"unsupported scenario_type={scenario_type}")
        results.append({"scenario_id": scenario_id, "status": "PASS", "summary": summary})
    except AssertionError as exc:
        failures.append(f"{scenario_id}: {exc}")

for result in results:
    print(f"PASS {result['scenario_id']}: {json.dumps(result['summary'], ensure_ascii=True)}")

if failures:
    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    raise SystemExit(1)

print("PASS overall: all requested scenarios validated successfully")
PY
