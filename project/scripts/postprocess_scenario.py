#!/usr/bin/env python3
import argparse
import csv
import json
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCENARIO_POLICY = {
    "idle_b1": {
        "scenario_type": "idle_b1",
        "label_binary": "Benign",
        "label_coarse": "Benign",
        "label_fine": "idle-heartbeat",
        "description": "B1 operational idle state with Heartbeat-only OCPP traffic during the evaluation window.",
    },
    "charging": {
        "scenario_type": "charging",
        "label_binary": "Benign",
        "label_coarse": "Benign",
        "label_fine": "normal-charging",
        "description": "Normal charging with concurrent OCPP charging lifecycle traffic and ISO 15118 EVCC-SECC activity.",
    },
}

EVENT_BOUNDARY_NAMES = {
    "scenario_window_start",
    "scenario_window_end",
    "scenario_measurement_started",
    "scenario_measurement_completed",
}

SCENARIO_MANIFEST_HEADERS = [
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
]

TIME_WINDOW_HEADERS = [
    "scenario_id",
    "window_id",
    "start_time_epoch",
    "end_time_epoch",
    "role",
    "label_binary",
    "label_coarse",
    "label_fine",
    "description",
]

PCAP_INDEX_HEADERS = [
    "scenario_id",
    "pcap_file",
    "capture_point",
    "interface",
    "start_time_epoch",
    "end_time_epoch",
    "role",
]

FLOW_LABEL_HEADERS = [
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
]


def now_fields() -> tuple[float, str]:
    epoch = time.time()
    iso = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return epoch, iso


def iso_from_epoch(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_timestamp_epoch(record: dict[str, Any]) -> float:
    value = record.get("timestamp_epoch")
    if value is not None and value != "":
        return float(value)
    value = record.get("timestamp_iso") or record.get("timestamp")
    if not value:
        raise ValueError(f"Record missing timestamp: {record}")
    normalized = str(value).replace("Z", "+00:00")
    return datetime.fromisoformat(normalized).timestamp()


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists() or path.stat().st_size == 0:
        return []
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        return list(reader)


def write_csv_rows(path: Path, headers: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers)
        writer.writeheader()
        for row in rows:
            writer.writerow({header: row.get(header, "") for header in headers})


def upsert_csv_rows(path: Path, headers: list[str], scenario_id: str, rows: list[dict[str, Any]], sort_key) -> None:
    existing = [row for row in read_csv_rows(path) if row.get("scenario_id") != scenario_id]
    combined = existing + rows
    combined.sort(key=sort_key)
    write_csv_rows(path, headers, combined)


def upsert_jsonl_rows(path: Path, scenario_id: str, rows: list[dict[str, Any]]) -> None:
    existing = []
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            payload = json.loads(line)
            if payload.get("scenario_id") != scenario_id:
                existing.append(payload)
    combined = existing + rows
    combined.sort(key=lambda row: (float(row.get("timestamp_epoch", 0.0)), row.get("event_id", "")))
    with path.open("w", encoding="utf-8") as handle:
        for row in combined:
            handle.write(json.dumps(row, ensure_ascii=True) + "\n")


def collect_structured_events(
    scenario_id: str,
    scenario_type: str,
    shared_dir: Path,
    logs_dir: Path,
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []

    for path, source in [
        (logs_dir / "evse" / "evse_ocpp.jsonl", "evse"),
        (logs_dir / "csms" / "csms_ocpp.jsonl", "csms"),
    ]:
        for row in read_jsonl(path):
            epoch = parse_timestamp_epoch(row)
            events.append(
                {
                    "scenario_id": scenario_id,
                    "scenario_type": scenario_type,
                    "timestamp_epoch": epoch,
                    "timestamp_iso": row.get("timestamp_iso") or row.get("timestamp") or iso_from_epoch(epoch),
                    "source": source,
                    "protocol": "OCPP1.6J",
                    "message_name": row.get("action") or row.get("frame_type") or "unknown",
                    "direction": row.get("direction", "internal"),
                    "raw": row.get("raw") or json.dumps(row, ensure_ascii=True),
                }
            )

    for row in read_jsonl(logs_dir / "evse" / "evse_scenario.jsonl"):
        epoch = parse_timestamp_epoch(row)
        events.append(
            {
                "scenario_id": scenario_id,
                "scenario_type": scenario_type,
                "timestamp_epoch": epoch,
                "timestamp_iso": row.get("timestamp_iso") or row.get("timestamp") or iso_from_epoch(epoch),
                "source": "evse_scenario",
                "protocol": "control",
                "message_name": row.get("event", "unknown"),
                "direction": "internal",
                "raw": json.dumps(row, ensure_ascii=True),
            }
        )

    launcher_pattern = re.compile(
        r"timestamp_iso=(?P<timestamp_iso>\S+)\s+timestamp_epoch=(?P<timestamp_epoch>\S+)\s+event=(?P<event>\S+)"
    )
    for path, source in [
        (logs_dir / "evse" / "secc.log", "secc_launcher"),
        (logs_dir / "evcc" / "evcc.log", "evcc_launcher"),
    ]:
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            match = launcher_pattern.search(line)
            if not match:
                continue
            events.append(
                {
                    "scenario_id": scenario_id,
                    "scenario_type": scenario_type,
                    "timestamp_epoch": float(match.group("timestamp_epoch")),
                    "timestamp_iso": match.group("timestamp_iso"),
                    "source": source,
                    "protocol": "ISO15118",
                    "message_name": match.group("event"),
                    "direction": "internal",
                    "raw": line,
                }
            )

    for marker_path, message_name in [
        (shared_dir / "scenario_start.json", "scenario_window_start"),
        (shared_dir / "scenario_end.json", "scenario_window_end"),
    ]:
        marker = read_json(marker_path)
        events.append(
            {
                "scenario_id": scenario_id,
                "scenario_type": scenario_type,
                "timestamp_epoch": float(marker["timestamp_epoch"]),
                "timestamp_iso": marker["timestamp_iso"],
                "source": "orchestrator",
                "protocol": "control",
                "message_name": message_name,
                "direction": "internal",
                "raw": json.dumps(marker, ensure_ascii=True),
            }
        )

    events.sort(key=lambda row: (float(row["timestamp_epoch"]), row["source"], row["message_name"]))
    return events


def validate_scenario(
    scenario_id: str,
    scenario_type: str,
    pcap_path: Path,
    shared_dir: Path,
    logs_dir: Path,
    heartbeat_interval_sec: int,
) -> dict[str, Any]:
    if not pcap_path.exists() or pcap_path.stat().st_size == 0:
        raise SystemExit("PCAP file is missing or empty")

    scenario_start = read_json(shared_dir / "scenario_start.json")
    scenario_end = read_json(shared_dir / "scenario_end.json")
    measurement_start_epoch = float(scenario_start["timestamp_epoch"])
    measurement_end_epoch = float(scenario_end["timestamp_epoch"])

    evse_ocpp = read_jsonl(logs_dir / "evse" / "evse_ocpp.jsonl")
    evse_scenario = read_jsonl(logs_dir / "evse" / "evse_scenario.jsonl")
    if not evse_ocpp:
        raise SystemExit("Missing EVSE OCPP logs")
    if not evse_scenario:
        raise SystemExit("Missing EVSE scenario logs")

    measurement_rows = [row for row in evse_ocpp if parse_timestamp_epoch(row) >= measurement_start_epoch]
    boot_rows_after_start = [row for row in evse_ocpp if row.get("action") == "BootNotification" and parse_timestamp_epoch(row) >= measurement_start_epoch]
    if boot_rows_after_start:
        raise SystemExit("BootNotification appears inside the measurement window")

    if scenario_type == "idle_b1":
        measurement_heartbeats = [
            row
            for row in measurement_rows
            if row.get("direction") == "sent" and row.get("frame_type") == "CALL" and row.get("action") == "Heartbeat"
        ]
        measurement_duration_sec = max(0.0, measurement_end_epoch - measurement_start_epoch)
        expected_min_heartbeats = max(1, int(measurement_duration_sec // max(1, heartbeat_interval_sec)))
        if len(measurement_heartbeats) < expected_min_heartbeats:
            raise SystemExit(
                f"Expected at least {expected_min_heartbeats} Heartbeat requests, found {len(measurement_heartbeats)}"
            )
        return {
            "pcap_bytes": pcap_path.stat().st_size,
            "measurement_start_epoch": measurement_start_epoch,
            "measurement_end_epoch": measurement_end_epoch,
            "measurement_heartbeats": len(measurement_heartbeats),
            "expected_min_heartbeats": expected_min_heartbeats,
        }

    if scenario_type == "charging":
        required_actions = {"Heartbeat", "StartTransaction", "MeterValues", "StopTransaction"}
        seen_actions = {
            row.get("action")
            for row in measurement_rows
            if row.get("direction") == "sent" and row.get("frame_type") == "CALL"
        }
        missing = sorted(required_actions - seen_actions)
        if missing:
            raise SystemExit(f"Missing expected charging OCPP actions: {', '.join(missing)}")

        evcc_log = logs_dir / "evcc" / "evcc.log"
        secc_log = logs_dir / "evse" / "secc.log"
        if not evcc_log.exists() or evcc_log.stat().st_size == 0:
            raise SystemExit("EVCC log is missing or empty")
        if not secc_log.exists() or secc_log.stat().st_size == 0:
            raise SystemExit("SECC log is missing or empty")

        iso_regex = re.compile(
            r"(sdp|sessionsetup|supportedappprotocol|service discovery|chargeparameterdiscovery|powerdelivery|udp|tcp|launcher_ready)",
            re.IGNORECASE,
        )
        if not (iso_regex.search(evcc_log.read_text(encoding="utf-8", errors="ignore")) or iso_regex.search(secc_log.read_text(encoding="utf-8", errors="ignore"))):
            raise SystemExit("EVCC/SECC logs do not show an ISO 15118 communication attempt")

        return {
            "pcap_bytes": pcap_path.stat().st_size,
            "measurement_start_epoch": measurement_start_epoch,
            "measurement_end_epoch": measurement_end_epoch,
            "measurement_actions": sorted(action for action in seen_actions if action),
        }

    raise SystemExit(f"Unsupported scenario_type={scenario_type}")


def classify_event(
    event: dict[str, Any],
    setup_start_epoch: float,
    measurement_start_epoch: float,
    measurement_end_epoch: float,
    policy: dict[str, str],
) -> dict[str, str]:
    timestamp_epoch = float(event["timestamp_epoch"])
    message_name = event["message_name"]
    if message_name in EVENT_BOUNDARY_NAMES:
        return {
            "label_binary": "Transition",
            "label_coarse": "Transition",
            "label_fine": "scenario-boundary",
            "role": "exclude",
        }
    if setup_start_epoch <= timestamp_epoch < measurement_start_epoch:
        return {
            "label_binary": "Setup",
            "label_coarse": "Setup",
            "label_fine": "precondition-setup",
            "role": "exclude",
        }
    if measurement_start_epoch <= timestamp_epoch <= measurement_end_epoch:
        return {
            "label_binary": policy["label_binary"],
            "label_coarse": policy["label_coarse"],
            "label_fine": policy["label_fine"],
            "role": "evaluate",
        }
    if timestamp_epoch > measurement_end_epoch:
        return {
            "label_binary": "Transition",
            "label_coarse": "Transition",
            "label_fine": "post-scenario",
            "role": "exclude",
        }
    return {
        "label_binary": "Unknown",
        "label_coarse": "Unknown",
        "label_fine": "unmapped-event",
        "role": "exclude",
    }


def extract_flows(pcap_path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    tshark_path = shutil.which("tshark")
    if tshark_path is None:
        return [], {"available": False, "method": None, "reason": "tshark_not_installed_on_host"}

    cmd = [
        tshark_path,
        "-r",
        str(pcap_path),
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "quote=n",
        "-e",
        "frame.time_epoch",
        "-e",
        "ip.src",
        "-e",
        "ipv6.src",
        "-e",
        "ip.dst",
        "-e",
        "ipv6.dst",
        "-e",
        "tcp.srcport",
        "-e",
        "udp.srcport",
        "-e",
        "tcp.dstport",
        "-e",
        "udp.dstport",
        "-e",
        "tcp.stream",
        "-e",
        "udp.stream",
        "-e",
        "frame.protocols",
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    except subprocess.CalledProcessError as exc:
        return [], {"available": False, "method": "tshark", "reason": exc.stderr.strip() or "tshark_failed"}

    flows: dict[tuple[Any, ...], dict[str, Any]] = {}
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) < 12:
            continue
        frame_time_epoch, ip_src, ipv6_src, ip_dst, ipv6_dst, tcp_sport, udp_sport, tcp_dport, udp_dport, tcp_stream, udp_stream, frame_protocols = fields[:12]
        src_ip = ip_src or ipv6_src
        dst_ip = ip_dst or ipv6_dst
        if not src_ip or not dst_ip:
            continue
        transport = "other"
        src_port = ""
        dst_port = ""
        stream_id = ""
        if tcp_sport or tcp_dport:
            transport = "tcp"
            src_port = tcp_sport
            dst_port = tcp_dport
            stream_id = tcp_stream
        elif udp_sport or udp_dport:
            transport = "udp"
            src_port = udp_sport
            dst_port = udp_dport
            stream_id = udp_stream

        endpoint_a = (src_ip, src_port)
        endpoint_b = (dst_ip, dst_port)
        ordered = sorted([endpoint_a, endpoint_b])
        if stream_id:
            key = (transport, stream_id)
        else:
            key = (transport, ordered[0][0], ordered[0][1], ordered[1][0], ordered[1][1], frame_protocols)

        epoch = float(frame_time_epoch)
        flow = flows.get(key)
        if flow is None:
            flows[key] = {
                "transport": transport,
                "protocols": frame_protocols,
                "src_ip": ordered[0][0],
                "src_port": ordered[0][1],
                "dst_ip": ordered[1][0],
                "dst_port": ordered[1][1],
                "start_time_epoch": epoch,
                "end_time_epoch": epoch,
            }
        else:
            flow["start_time_epoch"] = min(flow["start_time_epoch"], epoch)
            flow["end_time_epoch"] = max(flow["end_time_epoch"], epoch)

    sorted_flows = sorted(flows.values(), key=lambda row: (row["start_time_epoch"], row["end_time_epoch"], row["transport"]))
    return sorted_flows, {"available": True, "method": "tshark", "reason": None}


def classify_flow(
    flow: dict[str, Any],
    setup_window: dict[str, Any],
    measurement_window: dict[str, Any],
    policy: dict[str, str],
) -> dict[str, str]:
    start_epoch = float(flow["start_time_epoch"])
    end_epoch = float(flow["end_time_epoch"])

    setup_start = float(setup_window["start_time_epoch"])
    setup_end = float(setup_window["end_time_epoch"])
    measurement_start = float(measurement_window["start_time_epoch"])
    measurement_end = float(measurement_window["end_time_epoch"])

    if start_epoch >= measurement_start and end_epoch <= measurement_end:
        return {
            "label_binary": policy["label_binary"],
            "label_coarse": policy["label_coarse"],
            "label_fine": policy["label_fine"],
            "role": "evaluate",
            "mapping_reason": "within_measurement_window",
        }
    if start_epoch >= setup_start and end_epoch <= setup_end:
        return {
            "label_binary": "Setup",
            "label_coarse": "Setup",
            "label_fine": "precondition-setup",
            "role": "exclude",
            "mapping_reason": "within_setup_window",
        }
    overlaps_setup = start_epoch < setup_end and end_epoch > setup_start
    overlaps_measurement = start_epoch < measurement_end and end_epoch > measurement_start
    if overlaps_setup and overlaps_measurement:
        return {
            "label_binary": "Transition",
            "label_coarse": "Transition",
            "label_fine": "boundary-overlap",
            "role": "exclude",
            "mapping_reason": "overlaps_setup_and_measurement",
        }
    if (start_epoch < measurement_start < end_epoch) or (start_epoch < measurement_end < end_epoch):
        return {
            "label_binary": "Transition",
            "label_coarse": "Transition",
            "label_fine": "boundary-overlap",
            "role": "exclude",
            "mapping_reason": "crosses_measurement_boundary",
        }
    return {
        "label_binary": "Unknown",
        "label_coarse": "Unknown",
        "label_fine": "unmapped-flow",
        "role": "exclude",
        "mapping_reason": "no_matching_window",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate a captured scenario and write label metadata files.")
    parser.add_argument("--scenario-id", required=True)
    parser.add_argument("--scenario-type", required=True, choices=sorted(SCENARIO_POLICY))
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

    pcap_path = project_dir / args.pcap_file
    policy = SCENARIO_POLICY[args.scenario_type]

    validation_summary = validate_scenario(
        scenario_id=args.scenario_id,
        scenario_type=args.scenario_type,
        pcap_path=pcap_path,
        shared_dir=shared_dir,
        logs_dir=logs_dir,
        heartbeat_interval_sec=args.heartbeat_interval_sec,
    )

    scenario_start = read_json(shared_dir / "scenario_start.json")
    scenario_end = read_json(shared_dir / "scenario_end.json")
    measurement_start_epoch = float(scenario_start["timestamp_epoch"])
    measurement_end_epoch = float(scenario_end["timestamp_epoch"])

    events = collect_structured_events(
        scenario_id=args.scenario_id,
        scenario_type=args.scenario_type,
        shared_dir=shared_dir,
        logs_dir=logs_dir,
    )
    setup_start_epoch = min((float(event["timestamp_epoch"]) for event in events if float(event["timestamp_epoch"]) <= measurement_start_epoch), default=measurement_start_epoch)

    setup_window = {
        "scenario_id": args.scenario_id,
        "window_id": "setup_precondition",
        "start_time_epoch": f"{setup_start_epoch:.6f}",
        "end_time_epoch": f"{measurement_start_epoch:.6f}",
        "role": "exclude",
        "label_binary": "Setup",
        "label_coarse": "Setup",
        "label_fine": "precondition-setup",
        "description": "Initial WebSocket and OCPP setup, including BootNotification acceptance and EVSE readiness confirmation.",
    }
    measurement_window = {
        "scenario_id": args.scenario_id,
        "window_id": "measurement_evaluate",
        "start_time_epoch": f"{measurement_start_epoch:.6f}",
        "end_time_epoch": f"{measurement_end_epoch:.6f}",
        "role": "evaluate",
        "label_binary": policy["label_binary"],
        "label_coarse": policy["label_coarse"],
        "label_fine": policy["label_fine"],
        "description": policy["description"],
    }

    event_rows = []
    for index, event in enumerate(events, start=1):
        labels = classify_event(event, setup_start_epoch, measurement_start_epoch, measurement_end_epoch, policy)
        event_rows.append(
            {
                "event_id": f"{args.scenario_id}-{index:05d}",
                "scenario_id": args.scenario_id,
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

    pcap_role = "mixed" if args.capture_start_epoch < measurement_start_epoch or args.capture_end_epoch > measurement_end_epoch else "evaluate"
    manifest_row = {
        "scenario_id": args.scenario_id,
        "scenario_type": args.scenario_type,
        "pcap_file": args.pcap_file,
        "capture_point": args.capture_point,
        "interface": args.interface,
        "setup_start_time_epoch": f"{setup_start_epoch:.6f}",
        "measurement_start_time_epoch": f"{measurement_start_epoch:.6f}",
        "measurement_end_time_epoch": f"{measurement_end_epoch:.6f}",
        "capture_start_time_epoch": f"{args.capture_start_epoch:.6f}",
        "capture_end_time_epoch": f"{args.capture_end_epoch:.6f}",
        "label_binary": policy["label_binary"],
        "label_coarse": policy["label_coarse"],
        "label_fine": policy["label_fine"],
        "role": "evaluate",
        "description": policy["description"],
    }
    pcap_index_row = {
        "scenario_id": args.scenario_id,
        "pcap_file": args.pcap_file,
        "capture_point": args.capture_point,
        "interface": args.interface,
        "start_time_epoch": f"{args.capture_start_epoch:.6f}",
        "end_time_epoch": f"{args.capture_end_epoch:.6f}",
        "role": pcap_role,
    }

    flows, flow_extraction = extract_flows(pcap_path)
    flow_rows: list[dict[str, Any]] = []
    if flows:
        for index, flow in enumerate(flows, start=1):
            labels = classify_flow(flow, setup_window, measurement_window, policy)
            flow_rows.append(
                {
                    "scenario_id": args.scenario_id,
                    "flow_id": f"{args.scenario_id}-flow-{index:05d}",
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
    else:
        flow_rows.append(
            {
                "scenario_id": args.scenario_id,
                "flow_id": f"{args.scenario_id}-flow-unavailable",
                "transport": "",
                "protocols": "",
                "src_ip": "",
                "src_port": "",
                "dst_ip": "",
                "dst_port": "",
                "start_time_epoch": "",
                "end_time_epoch": "",
                "label_binary": "Unknown",
                "label_coarse": "Unknown",
                "label_fine": "flow-extraction-unavailable",
                "role": "exclude",
                "mapping_reason": flow_extraction["reason"] or "no_flows_extracted",
            }
        )

    upsert_csv_rows(
        labels_dir / "scenario_manifest.csv",
        SCENARIO_MANIFEST_HEADERS,
        args.scenario_id,
        [manifest_row],
        sort_key=lambda row: (row.get("scenario_id", ""), float(row.get("measurement_start_time_epoch", 0.0))),
    )
    upsert_csv_rows(
        labels_dir / "time_windows.csv",
        TIME_WINDOW_HEADERS,
        args.scenario_id,
        [setup_window, measurement_window],
        sort_key=lambda row: (row.get("scenario_id", ""), row.get("window_id", "")),
    )
    upsert_jsonl_rows(labels_dir / "event_labels.jsonl", args.scenario_id, event_rows)
    upsert_csv_rows(
        labels_dir / "pcap_index.csv",
        PCAP_INDEX_HEADERS,
        args.scenario_id,
        [pcap_index_row],
        sort_key=lambda row: (row.get("scenario_id", ""), float(row.get("start_time_epoch", 0.0))),
    )
    upsert_csv_rows(
        labels_dir / "flow_labels.csv",
        FLOW_LABEL_HEADERS,
        args.scenario_id,
        flow_rows,
        sort_key=lambda row: (row.get("scenario_id", ""), row.get("flow_id", "")),
    )

    dataset_epoch, dataset_iso = now_fields()
    scenario_manifest_rows = read_csv_rows(labels_dir / "scenario_manifest.csv")
    metadata = {
        "dataset_name": "docker-evse-ocpp16-iso15118-testbed",
        "generated_at_epoch": dataset_epoch,
        "generated_at_iso": dataset_iso,
        "ocpp_version": "1.6J",
        "final_dataset_definition": "The final dataset consists of PCAP files plus label metadata files; PCAP files alone are not sufficient.",
        "label_files": [
            "labels/scenario_manifest.csv",
            "labels/time_windows.csv",
            "labels/event_labels.jsonl",
            "labels/pcap_index.csv",
            "labels/flow_labels.csv",
            "labels/dataset_metadata.json",
        ],
        "scenarios_present": scenario_manifest_rows,
        "label_policy": {
            "setup_precondition": {
                "label_binary": "Setup",
                "role": "exclude",
                "definition": "BootNotification and initial WebSocket/OCPP setup are precondition events outside the evaluation window.",
            },
            "idle_b1_measurement": {
                "label_binary": "Benign",
                "label_coarse": "Benign",
                "label_fine": "idle-heartbeat",
                "role": "evaluate",
            },
            "charging_measurement": {
                "label_binary": "Benign",
                "label_coarse": "Benign",
                "label_fine": "normal-charging",
                "role": "evaluate",
            },
            "transition_policy": {
                "label_binary": "Transition",
                "role": "exclude",
            },
            "unknown_policy": {
                "label_binary": "Unknown",
                "role": "exclude",
            },
        },
        "flow_extraction": flow_extraction,
        "last_processed_scenario": {
            "scenario_id": args.scenario_id,
            "scenario_type": args.scenario_type,
            "pcap_file": args.pcap_file,
        },
    }
    (labels_dir / "dataset_metadata.json").write_text(json.dumps(metadata, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")

    print(
        json.dumps(
            {
                "scenario_id": args.scenario_id,
                "scenario_type": args.scenario_type,
                "pcap_file": args.pcap_file,
                "labels_dir": str(labels_dir),
                "validation": validation_summary,
                "flow_extraction": flow_extraction,
            }
        )
    )


if __name__ == "__main__":
    main()
