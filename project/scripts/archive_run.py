#!/usr/bin/env python3
import argparse
import csv
import hashlib
import json
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


CSV_HEADERS = {
    "scenario_manifest.csv": [
        "scenario_id",
        "scenario_type",
        "pcap_file",
        "capture_point",
        "interface",
        "setup_start_time_epoch",
        "measurement_start_time_epoch",
        "measurement_end_time_epoch",
        "capture_start_time_epoch",
        "capture_end_time_epoch",
        "label_binary",
        "label_coarse",
        "label_fine",
        "role",
        "description",
    ],
    "time_windows.csv": [
        "scenario_id",
        "window_id",
        "start_time_epoch",
        "end_time_epoch",
        "role",
        "label_binary",
        "label_coarse",
        "label_fine",
        "description",
    ],
    "pcap_index.csv": [
        "scenario_id",
        "pcap_file",
        "capture_point",
        "interface",
        "start_time_epoch",
        "end_time_epoch",
        "role",
    ],
    "flow_labels.csv": [
        "scenario_id",
        "flow_id",
        "transport",
        "protocols",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "start_time_epoch",
        "end_time_epoch",
        "label_binary",
        "label_coarse",
        "label_fine",
        "role",
        "mapping_reason",
    ],
    "slot_manifest.csv": [
        "seed",
        "test_case_id",
        "scenario_id",
        "scenario_type",
        "slot",
        "slot_type",
        "event",
        "attack_category",
        "start_time_relative",
        "end_time_relative",
        "start_time_epoch",
        "end_time_epoch",
        "active_start_time_relative",
        "active_end_time_relative",
        "active_start_time_epoch",
        "active_end_time_epoch",
        "duration_sec",
        "guard_interval_sec",
        "target_ip",
        "target_port",
        "label_binary",
        "label_coarse",
        "label_fine",
        "evaluation_role",
    ],
    "attack_windows.csv": [
        "seed",
        "test_case_id",
        "scenario_id",
        "scenario_type",
        "slot",
        "attack_name",
        "attack_category",
        "start_time_relative",
        "end_time_relative",
        "start_time_epoch",
        "end_time_epoch",
        "target_ip",
        "target_port",
        "duration_sec",
        "packet_count",
        "packet_interval_ms",
        "dry_run",
    ],
    "transition_windows.csv": [
        "seed",
        "test_case_id",
        "scenario_id",
        "slot",
        "start_time_relative",
        "end_time_relative",
        "start_time_epoch",
        "end_time_epoch",
        "reason",
    ],
}


def now_fields() -> tuple[float, str]:
    epoch = time.time()
    iso = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return epoch, iso


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists() or path.stat().st_size == 0:
        return []
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv_rows(path: Path, headers: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers)
        writer.writeheader()
        for row in rows:
            writer.writerow({header: row.get(header, "") for header in headers})


def filter_csv_by_scenario(source_path: Path, dest_path: Path, scenario_id: str) -> list[dict[str, str]]:
    rows = [row for row in read_csv_rows(source_path) if row.get("scenario_id") == scenario_id]
    write_csv_rows(dest_path, CSV_HEADERS[source_path.name], rows)
    return rows


def filter_jsonl_by_scenario(source_path: Path, dest_path: Path, scenario_id: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if source_path.exists():
        for line in source_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            payload = json.loads(line)
            if payload.get("scenario_id") == scenario_id:
                rows.append(payload)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    with dest_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=True) + "\n")
    return rows


def copy_if_exists(source_path: Path, dest_path: Path) -> None:
    if not source_path.exists():
        return
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_path, dest_path)


def require_nonempty_file(path: Path, description: str) -> None:
    if not path.exists():
        raise FileNotFoundError(f"Missing required {description}: {path}")
    if not path.is_file():
        raise IsADirectoryError(f"Required {description} is not a file: {path}")
    if path.stat().st_size == 0:
        raise ValueError(f"Required {description} is empty: {path}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="Archive one scenario run into a timestamped directory.")
    parser.add_argument("--scenario-id", required=True)
    parser.add_argument("--scenario-type", required=True)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--pcap-file", required=True)
    parser.add_argument("--timing-log", required=True)
    args = parser.parse_args()

    project_dir = Path(__file__).resolve().parents[1]
    run_dir = project_dir / args.run_dir
    logs_dir = project_dir / "logs"
    labels_dir = project_dir / "labels"
    shared_dir = project_dir / "shared"
    pcap_source_path = project_dir / args.pcap_file
    pcap_archive_path = run_dir / args.pcap_file

    require_nonempty_file(pcap_source_path, "PCAP capture")

    (run_dir / "logs" / "csms").mkdir(parents=True, exist_ok=True)
    (run_dir / "logs" / "evse").mkdir(parents=True, exist_ok=True)
    (run_dir / "logs" / "evcc").mkdir(parents=True, exist_ok=True)
    (run_dir / "pcaps").mkdir(parents=True, exist_ok=True)
    (run_dir / "labels").mkdir(parents=True, exist_ok=True)
    (run_dir / "shared").mkdir(parents=True, exist_ok=True)

    pcap_archive_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(pcap_source_path, pcap_archive_path)
    require_nonempty_file(pcap_archive_path, "archived PCAP capture")
    pcap_metadata = {
        "pcap_file": args.pcap_file,
        "archived_pcap_file": str(Path(args.run_dir) / args.pcap_file),
        "size_bytes": pcap_archive_path.stat().st_size,
        "sha256": sha256_file(pcap_archive_path),
    }

    copy_if_exists(logs_dir / "csms" / "csms_ocpp.jsonl", run_dir / "logs" / "csms" / "csms_ocpp.jsonl")
    copy_if_exists(logs_dir / "evse" / "evse_ocpp.jsonl", run_dir / "logs" / "evse" / "evse_ocpp.jsonl")
    copy_if_exists(logs_dir / "evse" / "evse_scenario.jsonl", run_dir / "logs" / "evse" / "evse_scenario.jsonl")
    copy_if_exists(logs_dir / "evse" / "secc.log", run_dir / "logs" / "evse" / "secc.log")
    copy_if_exists(logs_dir / "evcc" / "evcc.log", run_dir / "logs" / "evcc" / "evcc.log")
    copy_if_exists(logs_dir / "attacker" / "attack_results.jsonl", run_dir / "logs" / "attacker" / "attack_results.jsonl")
    copy_if_exists(project_dir / args.timing_log, run_dir / args.timing_log)

    for marker_name in [
        "scenario_start.json",
        "scenario_stop.json",
        "scenario_end.json",
        "attack_plan.json",
        "start_scenario",
        "evse_boot_accepted",
        "evse_ready_for_capture",
    ]:
        copy_if_exists(shared_dir / marker_name, run_dir / "shared" / marker_name)

    scenario_rows = filter_csv_by_scenario(
        labels_dir / "scenario_manifest.csv",
        run_dir / "labels" / "scenario_manifest.csv",
        args.scenario_id,
    )
    time_window_rows = filter_csv_by_scenario(
        labels_dir / "time_windows.csv",
        run_dir / "labels" / "time_windows.csv",
        args.scenario_id,
    )
    pcap_index_rows = filter_csv_by_scenario(
        labels_dir / "pcap_index.csv",
        run_dir / "labels" / "pcap_index.csv",
        args.scenario_id,
    )
    flow_rows = filter_csv_by_scenario(
        labels_dir / "flow_labels.csv",
        run_dir / "labels" / "flow_labels.csv",
        args.scenario_id,
    )
    event_rows = filter_jsonl_by_scenario(
        labels_dir / "event_labels.jsonl",
        run_dir / "labels" / "event_labels.jsonl",
        args.scenario_id,
    )
    extra_counts = {}
    for filename in ["slot_manifest.csv", "attack_windows.csv", "transition_windows.csv"]:
        source_path = labels_dir / filename
        if source_path.exists():
            rows = filter_csv_by_scenario(source_path, run_dir / "labels" / filename, args.scenario_id)
            extra_counts[filename] = len(rows)

    metadata_source = labels_dir / "dataset_metadata.json"
    metadata: dict[str, Any] = {}
    if metadata_source.exists() and metadata_source.stat().st_size > 0:
        metadata = json.loads(metadata_source.read_text(encoding="utf-8"))
    archived_epoch, archived_iso = now_fields()
    metadata["generated_at_epoch"] = archived_epoch
    metadata["generated_at_iso"] = archived_iso
    metadata["scenarios_present"] = scenario_rows
    metadata["archived_run"] = {
        "scenario_id": args.scenario_id,
        "scenario_type": args.scenario_type,
        "run_dir": args.run_dir,
        "pcap_file": args.pcap_file,
        "pcap": pcap_metadata,
        "event_count": len(event_rows),
        "flow_count": len(flow_rows),
        "time_window_count": len(time_window_rows),
        "pcap_index_count": len(pcap_index_rows),
        **extra_counts,
    }
    (run_dir / "labels" / "dataset_metadata.json").write_text(
        json.dumps(metadata, ensure_ascii=True, indent=2) + "\n",
        encoding="utf-8",
    )

    run_metadata = {
        "scenario_id": args.scenario_id,
        "scenario_type": args.scenario_type,
        "run_dir": args.run_dir,
        "archived_at_epoch": archived_epoch,
        "archived_at_iso": archived_iso,
        "pcap_file": args.pcap_file,
        "pcap": pcap_metadata,
        "timing_log": args.timing_log,
    }
    (run_dir / "run_metadata.json").write_text(
        json.dumps(run_metadata, ensure_ascii=True, indent=2) + "\n",
        encoding="utf-8",
    )

    print(str(run_dir))


if __name__ == "__main__":
    main()
