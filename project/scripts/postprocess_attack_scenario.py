#!/usr/bin/env python3
import argparse
import csv
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import postprocess_scenario as base  # noqa: E402


SLOT_MANIFEST_HEADERS = [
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
]

ATTACK_WINDOW_HEADERS = [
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
]

TRANSITION_WINDOW_HEADERS = [
    "seed",
    "test_case_id",
    "scenario_id",
    "slot",
    "start_time_relative",
    "end_time_relative",
    "start_time_epoch",
    "end_time_epoch",
    "reason",
]


def now_fields() -> tuple[float, str]:
    epoch = time.time()
    iso = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return epoch, iso


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def contained(start: float, end: float, window: dict[str, Any]) -> bool:
    return start >= float(window["start_time_epoch"]) and end <= float(window["end_time_epoch"])


def contains_point(epoch: float, window: dict[str, Any]) -> bool:
    return float(window["start_time_epoch"]) <= epoch <= float(window["end_time_epoch"])


def overlaps(start: float, end: float, window: dict[str, Any]) -> bool:
    return start < float(window["end_time_epoch"]) and end > float(window["start_time_epoch"])


def build_windows(plan: dict[str, Any], measurement_start: float) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    slot_rows = []
    attack_rows = []
    transition_rows = []
    dry_run = not bool(plan.get("execute_attacks"))

    for slot in plan["slots"]:
        slot_start = measurement_start + float(slot["start_time_relative"])
        slot_end = measurement_start + float(slot["end_time_relative"])
        active_start = ""
        active_end = ""
        if slot["slot_type"] == "attack":
            active_start = measurement_start + float(slot["active_start_time_relative"])
            active_end = measurement_start + float(slot["active_end_time_relative"])
        slot_rows.append(
            {
                "seed": plan["seed"],
                "test_case_id": plan["test_case_id"],
                "scenario_id": plan["scenario_id"],
                "scenario_type": plan["scenario_type"],
                "slot": slot["slot"],
                "slot_type": slot["slot_type"],
                "event": slot["event"],
                "attack_category": slot.get("attack_category", ""),
                "start_time_relative": slot["start_time_relative"],
                "end_time_relative": slot["end_time_relative"],
                "start_time_epoch": f"{slot_start:.6f}",
                "end_time_epoch": f"{slot_end:.6f}",
                "active_start_time_relative": slot.get("active_start_time_relative", ""),
                "active_end_time_relative": slot.get("active_end_time_relative", ""),
                "active_start_time_epoch": f"{active_start:.6f}" if active_start != "" else "",
                "active_end_time_epoch": f"{active_end:.6f}" if active_end != "" else "",
                "duration_sec": slot["duration_sec"],
                "guard_interval_sec": slot["guard_interval_sec"],
                "target_ip": slot["target_ip"],
                "target_port": slot["target_port"],
                "label_binary": slot["label_binary"],
                "label_coarse": slot["label_coarse"],
                "label_fine": slot["label_fine"],
                "evaluation_role": slot["evaluation_role"],
            }
        )
        if slot["slot_type"] != "attack":
            continue

        active_window = {
            "seed": plan["seed"],
            "test_case_id": plan["test_case_id"],
            "scenario_id": plan["scenario_id"],
            "scenario_type": plan["scenario_type"],
            "slot": slot["slot"],
            "attack_name": slot["event"],
            "attack_category": slot["attack_category"],
            "start_time_relative": slot["active_start_time_relative"],
            "end_time_relative": slot["active_end_time_relative"],
            "start_time_epoch": f"{active_start:.6f}",
            "end_time_epoch": f"{active_end:.6f}",
            "target_ip": slot["target_ip"],
            "target_port": slot["target_port"],
            "duration_sec": slot["duration_sec"],
            "packet_count": slot["packet_count"],
            "packet_interval_ms": slot["packet_interval_ms"],
            "dry_run": str(dry_run).lower(),
        }
        attack_rows.append(active_window)

        guard_start_rel = max(float(slot["active_end_time_relative"]), float(slot["end_time_relative"]) - float(slot["guard_interval_sec"]))
        transition_specs = [
            (float(slot["start_time_relative"]), float(slot["active_start_time_relative"]), "pre-attack-context"),
            (float(slot["active_end_time_relative"]), guard_start_rel, "post-attack-observation"),
            (guard_start_rel, float(slot["end_time_relative"]), "guard-recovery"),
        ]
        for start_rel, end_rel, reason in transition_specs:
            if end_rel <= start_rel:
                continue
            transition_rows.append(
                {
                    "seed": plan["seed"],
                    "test_case_id": plan["test_case_id"],
                    "scenario_id": plan["scenario_id"],
                    "slot": slot["slot"],
                    "start_time_relative": f"{start_rel:.6f}",
                    "end_time_relative": f"{end_rel:.6f}",
                    "start_time_epoch": f"{measurement_start + start_rel:.6f}",
                    "end_time_epoch": f"{measurement_start + end_rel:.6f}",
                    "reason": reason,
                }
            )

    return slot_rows, attack_rows, transition_rows


def classify_by_windows(
    epoch: float,
    setup_start: float,
    measurement_start: float,
    measurement_end: float,
    attack_rows: list[dict[str, Any]],
    transition_rows: list[dict[str, Any]],
    slot_rows: list[dict[str, Any]],
    message_name: str = "",
) -> dict[str, str]:
    if message_name in base.EVENT_BOUNDARY_NAMES:
        return {"label_binary": "Transition", "label_coarse": "Transition", "label_fine": "scenario-boundary", "role": "exclude"}
    if setup_start <= epoch < measurement_start:
        return {"label_binary": "Setup", "label_coarse": "Setup", "label_fine": "precondition-setup", "role": "exclude"}
    if epoch > measurement_end:
        return {"label_binary": "Transition", "label_coarse": "Transition", "label_fine": "post-scenario", "role": "exclude"}
    for row in attack_rows:
        if contains_point(epoch, row):
            return {"label_binary": "Attack", "label_coarse": row["attack_category"], "label_fine": row["attack_name"], "role": "evaluate"}
    for row in transition_rows:
        if contains_point(epoch, row):
            return {"label_binary": "Transition", "label_coarse": "Transition", "label_fine": row["reason"], "role": "exclude"}
    for row in slot_rows:
        if row["slot_type"] == "benign" and contains_point(epoch, row):
            return {"label_binary": "Benign", "label_coarse": "Benign", "label_fine": row["event"], "role": "evaluate"}
    if measurement_start <= epoch <= measurement_end:
        return {"label_binary": "Transition", "label_coarse": "Transition", "label_fine": "attack-slot-context", "role": "exclude"}
    return {"label_binary": "Unknown", "label_coarse": "Unknown", "label_fine": "unmapped-event", "role": "exclude"}


def classify_flow_by_windows(
    flow: dict[str, Any],
    setup_window: dict[str, Any],
    attack_rows: list[dict[str, Any]],
    transition_rows: list[dict[str, Any]],
    slot_rows: list[dict[str, Any]],
) -> dict[str, str]:
    start = float(flow["start_time_epoch"])
    end = float(flow["end_time_epoch"])
    if contained(start, end, setup_window):
        return {"label_binary": "Setup", "label_coarse": "Setup", "label_fine": "precondition-setup", "role": "exclude", "mapping_reason": "within_setup_window"}
    for row in attack_rows:
        if contained(start, end, row):
            return {"label_binary": "Attack", "label_coarse": row["attack_category"], "label_fine": row["attack_name"], "role": "evaluate", "mapping_reason": "within_attack_active_window"}
    for row in transition_rows:
        if overlaps(start, end, row):
            return {"label_binary": "Transition", "label_coarse": "Transition", "label_fine": row["reason"], "role": "exclude", "mapping_reason": "overlaps_transition_window"}
    for row in slot_rows:
        if row["slot_type"] == "benign" and contained(start, end, row):
            return {"label_binary": "Benign", "label_coarse": "Benign", "label_fine": row["event"], "role": "evaluate", "mapping_reason": "within_benign_slot"}
    for row in attack_rows:
        if overlaps(start, end, row):
            return {"label_binary": "Transition", "label_coarse": "Transition", "label_fine": "crosses_attack_active_window", "role": "exclude", "mapping_reason": "crosses_attack_active_window"}
    return {"label_binary": "Unknown", "label_coarse": "Unknown", "label_fine": "unmapped-flow", "role": "exclude", "mapping_reason": "no_matching_window"}


def collect_attack_events(plan: dict[str, Any], logs_dir: Path) -> list[dict[str, Any]]:
    events = []
    for row in read_jsonl(logs_dir / "attacker" / "attack_results.jsonl"):
        if row.get("scenario_id") != plan["scenario_id"]:
            continue
        events.append(
            {
                "scenario_id": plan["scenario_id"],
                "scenario_type": plan["scenario_type"],
                "timestamp_epoch": float(row["timestamp_epoch"]),
                "timestamp_iso": row["timestamp_iso"],
                "source": "attacker",
                "protocol": "attack",
                "message_name": row["attack_name"],
                "direction": "sent",
                "raw": json.dumps(row, ensure_ascii=True),
            }
        )
    return events


def main() -> None:
    parser = argparse.ArgumentParser(description="Postprocess a seed-based attack scenario capture.")
    parser.add_argument("--plan", required=True)
    parser.add_argument("--pcap-file", required=True)
    parser.add_argument("--capture-point", default="evse")
    parser.add_argument("--interface", default="any")
    parser.add_argument("--capture-start-epoch", required=True, type=float)
    parser.add_argument("--capture-end-epoch", required=True, type=float)
    parser.add_argument("--heartbeat-interval-sec", type=int, default=30)
    args = parser.parse_args()

    project_dir = Path(__file__).resolve().parents[1]
    shared_dir = project_dir / "shared"
    logs_dir = project_dir / "logs"
    labels_dir = project_dir / "labels"
    labels_dir.mkdir(parents=True, exist_ok=True)
    plan = json.loads((project_dir / args.plan).read_text(encoding="utf-8"))
    scenario_id = plan["scenario_id"]
    scenario_type = plan["scenario_type"]
    pcap_path = project_dir / args.pcap_file
    if not pcap_path.exists() or pcap_path.stat().st_size == 0:
        raise SystemExit("PCAP file is missing or empty")

    scenario_start = base.read_json(shared_dir / "scenario_start.json")
    scenario_end = base.read_json(shared_dir / "scenario_end.json")
    measurement_start = float(scenario_start["timestamp_epoch"])
    measurement_end = float(scenario_end["timestamp_epoch"])
    slot_rows, attack_rows, transition_rows = build_windows(plan, measurement_start)

    events = base.collect_structured_events(scenario_id, scenario_type, shared_dir, logs_dir)
    events.extend(collect_attack_events(plan, logs_dir))
    events.sort(key=lambda row: (float(row["timestamp_epoch"]), row["source"], row["message_name"]))
    setup_start = min((float(event["timestamp_epoch"]) for event in events if float(event["timestamp_epoch"]) <= measurement_start), default=measurement_start)

    setup_window = {
        "scenario_id": scenario_id,
        "window_id": "setup_precondition",
        "start_time_epoch": f"{setup_start:.6f}",
        "end_time_epoch": f"{measurement_start:.6f}",
        "role": "exclude",
        "label_binary": "Setup",
        "label_coarse": "Setup",
        "label_fine": "precondition-setup",
        "description": "Initial WebSocket and OCPP setup, including BootNotification acceptance and EVSE readiness confirmation.",
    }
    measurement_window = {
        "scenario_id": scenario_id,
        "window_id": "measurement_evaluate",
        "start_time_epoch": f"{measurement_start:.6f}",
        "end_time_epoch": f"{measurement_end:.6f}",
        "role": "evaluate",
        "label_binary": "Mixed",
        "label_coarse": "Benign+Attack",
        "label_fine": "seeded-recon-dos",
        "description": "Seeded external test scenario with five benign slots and five Recon/DoS attack slots.",
    }

    event_rows = []
    for index, event in enumerate(events, start=1):
        labels = classify_by_windows(
            float(event["timestamp_epoch"]),
            setup_start,
            measurement_start,
            measurement_end,
            attack_rows,
            transition_rows,
            slot_rows,
            event.get("message_name", ""),
        )
        event_rows.append(
            {
                "event_id": f"{scenario_id}-{index:05d}",
                "scenario_id": scenario_id,
                "timestamp_epoch": float(event["timestamp_epoch"]),
                "timestamp_iso": event["timestamp_iso"],
                "source": event["source"],
                "protocol": event["protocol"],
                "message_name": event["message_name"],
                "direction": event["direction"],
                "label_binary": labels["label_binary"],
                "label_coarse": labels["label_coarse"],
                "label_fine": labels["label_fine"],
                "role": labels["role"],
                "raw": event["raw"],
            }
        )

    flows, flow_extraction = base.extract_flows(pcap_path)
    flow_rows = []
    for index, flow in enumerate(flows, start=1):
        labels = classify_flow_by_windows(flow, setup_window, attack_rows, transition_rows, slot_rows)
        flow_rows.append(
            {
                "scenario_id": scenario_id,
                "flow_id": f"{scenario_id}-flow-{index:05d}",
                "transport": flow["transport"],
                "protocols": flow["protocols"],
                "src_ip": flow["src_ip"],
                "src_port": flow["src_port"],
                "dst_ip": flow["dst_ip"],
                "dst_port": flow["dst_port"],
                "start_time_epoch": f"{float(flow['start_time_epoch']):.6f}",
                "end_time_epoch": f"{float(flow['end_time_epoch']):.6f}",
                "label_binary": labels["label_binary"],
                "label_coarse": labels["label_coarse"],
                "label_fine": labels["label_fine"],
                "role": labels["role"],
                "mapping_reason": labels["mapping_reason"],
            }
        )
    if not flow_rows:
        flow_rows.append(
            {
                "scenario_id": scenario_id,
                "flow_id": f"{scenario_id}-flow-unavailable",
                "label_binary": "Unknown",
                "label_coarse": "Unknown",
                "label_fine": "flow-extraction-unavailable",
                "role": "exclude",
                "mapping_reason": flow_extraction["reason"] or "no_flows_extracted",
            }
        )

    pcap_role = "mixed" if args.capture_start_epoch < measurement_start or args.capture_end_epoch > measurement_end else "evaluate"
    manifest_row = {
        "scenario_id": scenario_id,
        "scenario_type": scenario_type,
        "pcap_file": args.pcap_file,
        "capture_point": args.capture_point,
        "interface": args.interface,
        "setup_start_time_epoch": f"{setup_start:.6f}",
        "measurement_start_time_epoch": f"{measurement_start:.6f}",
        "measurement_end_time_epoch": f"{measurement_end:.6f}",
        "capture_start_time_epoch": f"{args.capture_start_epoch:.6f}",
        "capture_end_time_epoch": f"{args.capture_end_epoch:.6f}",
        "label_binary": "Mixed",
        "label_coarse": "Benign+Attack",
        "label_fine": "seeded-recon-dos",
        "role": "evaluate",
        "description": "Seeded external test scenario with randomized benign and Recon/DoS attack slots.",
    }
    pcap_index_row = {
        "scenario_id": scenario_id,
        "pcap_file": args.pcap_file,
        "capture_point": args.capture_point,
        "interface": args.interface,
        "start_time_epoch": f"{args.capture_start_epoch:.6f}",
        "end_time_epoch": f"{args.capture_end_epoch:.6f}",
        "role": pcap_role,
    }

    base.upsert_csv_rows(labels_dir / "scenario_manifest.csv", base.SCENARIO_MANIFEST_HEADERS, scenario_id, [manifest_row], sort_key=lambda row: (row.get("scenario_id", ""), float(row.get("measurement_start_time_epoch", 0.0))))
    base.upsert_csv_rows(labels_dir / "time_windows.csv", base.TIME_WINDOW_HEADERS, scenario_id, [setup_window, measurement_window], sort_key=lambda row: (row.get("scenario_id", ""), row.get("window_id", "")))
    base.upsert_jsonl_rows(labels_dir / "event_labels.jsonl", scenario_id, event_rows)
    base.upsert_csv_rows(labels_dir / "pcap_index.csv", base.PCAP_INDEX_HEADERS, scenario_id, [pcap_index_row], sort_key=lambda row: (row.get("scenario_id", ""), float(row.get("start_time_epoch", 0.0))))
    base.upsert_csv_rows(labels_dir / "flow_labels.csv", base.FLOW_LABEL_HEADERS, scenario_id, flow_rows, sort_key=lambda row: (row.get("scenario_id", ""), row.get("flow_id", "")))
    base.upsert_csv_rows(labels_dir / "slot_manifest.csv", SLOT_MANIFEST_HEADERS, scenario_id, slot_rows, sort_key=lambda row: (row.get("scenario_id", ""), int(row.get("slot", 0))))
    base.upsert_csv_rows(labels_dir / "attack_windows.csv", ATTACK_WINDOW_HEADERS, scenario_id, attack_rows, sort_key=lambda row: (row.get("scenario_id", ""), int(row.get("slot", 0))))
    base.upsert_csv_rows(labels_dir / "transition_windows.csv", TRANSITION_WINDOW_HEADERS, scenario_id, transition_rows, sort_key=lambda row: (row.get("scenario_id", ""), int(row.get("slot", 0)), float(row.get("start_time_relative", 0.0))))

    dataset_epoch, dataset_iso = now_fields()
    metadata = {
        "dataset_name": "docker-evse-ocpp16-iso15118-testbed",
        "generated_at_epoch": dataset_epoch,
        "generated_at_iso": dataset_iso,
        "ocpp_version": "1.6J",
        "scenario_plan": plan,
        "final_dataset_definition": "The final dataset consists of PCAP files plus label metadata files; PCAP files alone are not sufficient.",
        "label_files": [
            "labels/scenario_manifest.csv",
            "labels/time_windows.csv",
            "labels/event_labels.jsonl",
            "labels/pcap_index.csv",
            "labels/flow_labels.csv",
            "labels/slot_manifest.csv",
            "labels/attack_windows.csv",
            "labels/transition_windows.csv",
            "labels/dataset_metadata.json",
        ],
        "scenarios_present": base.read_csv_rows(labels_dir / "scenario_manifest.csv"),
        "flow_extraction": flow_extraction,
    }
    (labels_dir / "dataset_metadata.json").write_text(json.dumps(metadata, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"scenario_id": scenario_id, "scenario_type": scenario_type, "pcap_file": args.pcap_file, "validation": {"attack_slots": len(attack_rows), "benign_slots": len([row for row in slot_rows if row["slot_type"] == "benign"]), "event_count": len(event_rows)}, "flow_extraction": flow_extraction}, ensure_ascii=True))


if __name__ == "__main__":
    main()
