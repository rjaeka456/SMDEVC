from __future__ import annotations

from dataclasses import dataclass
from io import StringIO
import ipaddress
import json
from pathlib import Path
import shutil
import subprocess
from typing import Any

from .schema_discovery import require_pandas


TSHARK_FIELDS = [
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "tcp.srcport",
    "udp.srcport",
    "tcp.dstport",
    "udp.dstport",
    "ip.proto",
    "ipv6.nxt",
    "_ws.col.Protocol",
    "frame.protocols",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.reset",
    "tcp.flags.fin",
    "tcp.len",
]


SERVICE_BY_PORT = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    443: "TLS",
    1883: "MQTT",
    4840: "OPC-UA",
    9000: "OCPP",
    15118: "ISO15118",
}

DEFAULT_STATION_IPS = {"172.28.240.10", "172.28.241.10", "fd00:1511:8::10"}
DEFAULT_TRUSTED_PEER_IPS = {"172.28.240.20", "172.28.241.20", "fd00:1511:8::20", "127.0.0.1"}


@dataclass(frozen=True)
class SeedRun:
    seed: int
    scenario_id: str
    run_dir: Path
    pcap_path: Path


def _first_present(row: Any, columns: list[str]) -> Any:
    for column in columns:
        if column in row and row[column] == row[column] and str(row[column]).strip() != "":
            return row[column]
    return None


def _sum_numeric_column(frame: Any, column: str) -> float:
    if column not in frame.columns:
        return 0.0
    return float(frame[column].fillna(0).sum())


def _is_special_ip(value: Any) -> bool:
    if value is None or value != value:
        return True
    text = str(value).strip()
    if not text:
        return True
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return True
    return ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified


def _read_network_context(run_dir: Path) -> tuple[set[str], set[str]]:
    plan_path = run_dir / "shared" / "attack_plan.json"
    station_ips = set(DEFAULT_STATION_IPS)
    trusted_peer_ips = set(DEFAULT_TRUSTED_PEER_IPS)
    try:
        plan = json.loads(plan_path.read_text())
    except Exception:
        plan = {}
    target_ip = str(plan.get("target_ip") or "").strip()
    if target_ip:
        station_ips.add(target_ip)
    return station_ips, trusted_peer_ips


def _remote_peer_ip(row: Any, station_ips: set[str]) -> str | None:
    src = str(row.get("src_ip") or "").strip()
    dst = str(row.get("dst_ip") or "").strip()
    if src in station_ips:
        return dst or None
    if dst in station_ips:
        return src or None
    return None


def _inbound_to_station(frame: Any, station_ips: set[str]) -> Any:
    if frame.empty or "dst_ip" not in frame.columns:
        return frame
    return frame[frame["dst_ip"].astype(str).isin(station_ips)]


def _protocol_mask(frame: Any, names: set[str]) -> Any:
    pd = require_pandas()
    if frame.empty or "protocol" not in frame.columns:
        return pd.Series(False, index=frame.index)
    numeric_by_name = {"TCP": {"6", "6.0"}, "UDP": {"17", "17.0"}, "ICMP": {"1", "1.0", "58", "58.0"}}
    accepted = {name.upper() for name in names}
    values = set()
    for name in accepted:
        values.add(name)
        values.update(numeric_by_name.get(name, set()))
    proto = frame["protocol"].astype(str).str.upper()
    return proto.isin(values)


def _inbound_access_to_station(frame: Any, station_ips: set[str]) -> Any:
    inbound = _inbound_to_station(frame, station_ips)
    if inbound.empty:
        return inbound
    pd = require_pandas()
    syn = pd.to_numeric(inbound["tcp_syn"], errors="coerce").fillna(0) if "tcp_syn" in inbound else pd.Series(0, index=inbound.index)
    ack = pd.to_numeric(inbound["tcp_ack"], errors="coerce").fillna(0) if "tcp_ack" in inbound else pd.Series(0, index=inbound.index)
    tcp_probe = (
        _protocol_mask(inbound, {"TCP"})
        & (syn.astype(float) > 0)
        & (ack.astype(float) == 0)
    )
    connectionless = _protocol_mask(inbound, {"UDP", "ICMP"})
    return inbound[tcp_probe | connectionless]


def _port_list(frame: Any) -> str:
    if frame.empty or "dst_port" not in frame.columns:
        return ""
    values = []
    for value in frame["dst_port"].dropna().unique():
        try:
            values.append(int(value))
        except (TypeError, ValueError):
            continue
    return ",".join(str(port) for port in sorted(set(values)))


def require_tshark() -> str:
    tshark = shutil.which("tshark")
    if not tshark:
        raise SystemExit("tshark is required to convert seeded pcap files to CSV windows. Install Wireshark/tshark first.")
    return tshark


def _validation_passed(run_dir: Path) -> bool:
    report_path = run_dir / "validation_report.txt"
    if not report_path.exists():
        return False
    return "PASS overall" in report_path.read_text(errors="ignore")


def find_seed_runs(runs_dir: Path, seeds: list[int], require_validation_pass: bool = True) -> list[SeedRun]:
    selected: dict[int, SeedRun] = {}
    fallback: dict[int, SeedRun] = {}
    for metadata_path in sorted(runs_dir.glob("*/run_metadata.json")):
        try:
            metadata = json.loads(metadata_path.read_text())
        except json.JSONDecodeError:
            continue
        scenario_id = str(metadata.get("scenario_id", ""))
        for seed in seeds:
            if scenario_id != f"tc001_seed{seed}":
                continue
            run_dir = metadata_path.parent
            archived = metadata.get("pcap", {}).get("archived_pcap_file")
            pcap_file = metadata.get("pcap_file")
            pcap_path = Path(archived) if archived else Path(pcap_file or "")
            if not pcap_path.is_absolute():
                pcap_path = run_dir.parent.parent / pcap_path
            if not pcap_path.exists():
                candidate = run_dir / "pcaps" / f"tc001_seed{seed}_evse.pcap"
                if candidate.exists():
                    pcap_path = candidate
            seed_run = SeedRun(seed=seed, scenario_id=scenario_id, run_dir=run_dir, pcap_path=pcap_path)
            fallback[seed] = seed_run
            if _validation_passed(run_dir):
                selected[seed] = seed_run
    if not require_validation_pass:
        selected = {seed: selected.get(seed, fallback[seed]) for seed in fallback}
    missing = [seed for seed in seeds if seed not in selected]
    if missing:
        qualifier = "validated archived run metadata" if require_validation_pass else "archived run metadata"
        raise SystemExit(f"Could not find {qualifier} for seeds: {missing}")
    return [selected[seed] for seed in seeds]


def tshark_pcap_to_packets(pcap_path: Path) -> Any:
    pd = require_pandas()
    tshark = require_tshark()
    cmd = [
        tshark,
        "-r",
        str(pcap_path),
        "-T",
        "fields",
        "-E",
        "header=y",
        "-E",
        "separator=,",
        "-E",
        "quote=d",
        "-E",
        "occurrence=f",
    ]
    for field in TSHARK_FIELDS:
        cmd.extend(["-e", field])
    completed = subprocess.run(cmd, check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if not completed.stdout.strip():
        return pd.DataFrame()
    raw = pd.read_csv(StringIO(completed.stdout))
    if raw.empty:
        return raw
    def numeric_column(name: str, default: float = 0.0) -> Any:
        if name not in raw.columns:
            return pd.Series(default, index=raw.index)
        return pd.to_numeric(raw[name], errors="coerce").fillna(default)

    out = pd.DataFrame(index=raw.index)
    out["timestamp"] = pd.to_numeric(raw.get("frame.time_epoch"), errors="coerce")
    out["byte_count"] = pd.to_numeric(raw.get("frame.len"), errors="coerce").fillna(0)
    out["src_ip"] = raw.apply(lambda row: _first_present(row, ["ip.src", "ipv6.src"]), axis=1)
    out["dst_ip"] = raw.apply(lambda row: _first_present(row, ["ip.dst", "ipv6.dst"]), axis=1)
    out["src_port"] = pd.to_numeric(raw.apply(lambda row: _first_present(row, ["tcp.srcport", "udp.srcport"]), axis=1), errors="coerce")
    out["dst_port"] = pd.to_numeric(raw.apply(lambda row: _first_present(row, ["tcp.dstport", "udp.dstport"]), axis=1), errors="coerce")
    proto = pd.to_numeric(raw.apply(lambda row: _first_present(row, ["ip.proto", "ipv6.nxt"]), axis=1), errors="coerce")
    protocol_text = raw.get("_ws.col.protocol")
    if protocol_text is None:
        protocol_text = raw.get("_ws.col.Protocol")
    if protocol_text is not None:
        text = protocol_text.astype(str).str.upper()
        proto = proto.fillna(text.map({"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58}))
    out["protocol"] = proto
    out["service_name"] = out["dst_port"].map(lambda value: SERVICE_BY_PORT.get(int(value), None) if value == value else None)
    if protocol_text is not None:
        out["service_name"] = out["service_name"].fillna(protocol_text.astype(str))
    out["frame_protocols"] = raw.get("frame.protocols")
    out["tcp_syn"] = numeric_column("tcp.flags.syn")
    out["tcp_ack"] = numeric_column("tcp.flags.ack")
    out["tcp_rst"] = numeric_column("tcp.flags.reset")
    out["tcp_fin"] = numeric_column("tcp.flags.fin")
    out["tcp_payload_bytes"] = numeric_column("tcp.len")
    return out.dropna(subset=["timestamp"])


def _read_measurement_window(run_dir: Path) -> tuple[float, float]:
    pd = require_pandas()
    windows_path = run_dir / "labels" / "time_windows.csv"
    windows = pd.read_csv(windows_path)
    measurement = windows[windows["role"].astype(str).str.lower() == "evaluate"]
    if measurement.empty:
        raise ValueError(f"No evaluate window in {windows_path}")
    row = measurement.iloc[0]
    return float(row["start_time_epoch"]), float(row["end_time_epoch"])


def _read_attack_windows(run_dir: Path) -> Any:
    pd = require_pandas()
    actual_path = run_dir / "logs" / "attacker" / "attack_results.jsonl"
    actual_rows = []
    if actual_path.exists():
        for line in actual_path.read_text(errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if item.get("dry_run") is True or item.get("success") is False:
                continue
            start = item.get("timestamp_epoch")
            end = item.get("end_time_epoch")
            if start is None or end is None:
                continue
            start = float(start)
            end = max(float(end), start + 1e-3)
            actual_rows.append(
                {
                    "start_time_epoch": start,
                    "end_time_epoch": end,
                    "attack_name": item.get("attack_name", "Attack"),
                    "attack_category": item.get("attack_category", "Attack"),
                    "slot": item.get("slot", ""),
                    "label_source": "actual_attack_results",
                }
            )
    if actual_rows:
        return pd.DataFrame(actual_rows)
    attack_path = run_dir / "labels" / "attack_windows.csv"
    if not attack_path.exists():
        return pd.DataFrame(columns=["start_time_epoch", "end_time_epoch", "attack_name", "attack_category"])
    return pd.read_csv(attack_path)


def _read_slot_windows(run_dir: Path) -> Any:
    pd = require_pandas()
    slot_path = run_dir / "labels" / "slot_manifest.csv"
    if not slot_path.exists():
        return pd.DataFrame(columns=["start_time_epoch", "end_time_epoch", "slot_type", "event"])
    return pd.read_csv(slot_path)


def _read_transition_windows(run_dir: Path) -> Any:
    pd = require_pandas()
    transition_path = run_dir / "labels" / "transition_windows.csv"
    if not transition_path.exists():
        return pd.DataFrame(columns=["start_time_epoch", "end_time_epoch", "reason"])
    return pd.read_csv(transition_path)


def _overlap_label(
    window_start: float,
    window_end: float,
    attack_windows: Any,
    slot_windows: Any,
    transition_windows: Any,
) -> tuple[int, str, str, str, str]:
    overlaps = attack_windows[
        (attack_windows["start_time_epoch"].astype(float) < window_end)
        & (attack_windows["end_time_epoch"].astype(float) > window_start)
    ]
    if overlaps.empty:
        attack_slots = slot_windows[
            (slot_windows["slot_type"].astype(str) == "attack")
            & (slot_windows["start_time_epoch"].astype(float) <= window_start)
            & (slot_windows["end_time_epoch"].astype(float) >= window_end)
        ]
        if not attack_slots.empty:
            return 0, "Transition", "attack-slot-observation", "exclude", "slot_manifest"
        benign_slots = slot_windows[
            (slot_windows["slot_type"].astype(str) == "benign")
            & (slot_windows["start_time_epoch"].astype(float) <= window_start)
            & (slot_windows["end_time_epoch"].astype(float) >= window_end)
        ]
        if not benign_slots.empty:
            first_benign = benign_slots.iloc[0]
            return 0, "Benign", str(first_benign.get("event", "Benign")), "evaluate", "slot_manifest"
        transition_overlaps = transition_windows[
            (transition_windows["start_time_epoch"].astype(float) < window_end)
            & (transition_windows["end_time_epoch"].astype(float) > window_start)
        ]
        if not transition_overlaps.empty:
            first_transition = transition_overlaps.iloc[0]
            return 0, "Transition", str(first_transition.get("reason", "transition")), "exclude", "transition_windows"
        return 0, "Benign", "Benign", "evaluate", "default"
    first = overlaps.iloc[0]
    return (
        1,
        str(first.get("attack_category", "Attack")),
        str(first.get("attack_name", "Attack")),
        "evaluate",
        str(first.get("label_source", "attack_windows")),
    )


def packets_to_seed_windows(
    packets: Any,
    seed_run: SeedRun,
    window_size_sec: float = 1.0,
    include_empty_windows: bool = True,
) -> Any:
    pd = require_pandas()
    start, end = _read_measurement_window(seed_run.run_dir)
    attack_windows = _read_attack_windows(seed_run.run_dir)
    slot_windows = _read_slot_windows(seed_run.run_dir)
    transition_windows = _read_transition_windows(seed_run.run_dir)
    station_ips, trusted_peer_ips = _read_network_context(seed_run.run_dir)
    packets = packets.copy()
    packets = packets[(packets["timestamp"] >= start) & (packets["timestamp"] < end)]
    if packets.empty:
        packets["remote_peer_ip"] = []
        packets["untrusted_peer"] = []
    else:
        packets["remote_peer_ip"] = packets.apply(lambda row: _remote_peer_ip(row, station_ips), axis=1)
        packets["untrusted_peer"] = packets["remote_peer_ip"].map(
            lambda value: value is not None and value not in trusted_peer_ips and value not in station_ips and not _is_special_ip(value)
        )
    if include_empty_windows:
        count = int((end - start + window_size_sec - 1e-9) // window_size_sec)
        frame = pd.DataFrame({"window_offset": list(range(count))})
        frame["window_start"] = start + frame["window_offset"] * window_size_sec
    else:
        packets["window_offset"] = ((packets["timestamp"] - start) // window_size_sec).astype(int)
        frame = pd.DataFrame({"window_offset": sorted(packets["window_offset"].unique())})
        frame["window_start"] = start + frame["window_offset"] * window_size_sec
    if packets.empty:
        grouped = {}
    else:
        packets["window_offset"] = ((packets["timestamp"] - start) // window_size_sec).astype(int)
        packets["flow_key"] = (
            packets["src_ip"].astype(str)
            + "|"
            + packets["dst_ip"].astype(str)
            + "|"
            + packets["src_port"].astype(str)
            + "|"
            + packets["dst_port"].astype(str)
            + "|"
            + packets["protocol"].astype(str)
        )
        grouped = {int(offset): group for offset, group in packets.groupby("window_offset")}
    rows: list[dict[str, Any]] = []
    for _, item in frame.iterrows():
        offset = int(item["window_offset"])
        window_start = float(item["window_start"])
        window_end = window_start + window_size_sec
        group = grouped.get(offset)
        rolling_metrics: dict[str, float | int] = {}
        for rolling_sec in [5, 10, 30]:
            rolling_start = max(start, window_end - rolling_sec)
            if packets.empty:
                rolling_group = packets
            else:
                rolling_group = packets[(packets["timestamp"] >= rolling_start) & (packets["timestamp"] < window_end)]
            if rolling_group.empty:
                rolling_packet_count = 0
                rolling_byte_count = 0.0
                rolling_flow_count = 0
                rolling_unique_dst_ports = 0
                rolling_unique_services = 0
                rolling_inbound_packet_count = 0
                rolling_inbound_flow_count = 0
                rolling_inbound_unique_dst_ports = 0
                rolling_inbound_unique_services = 0
                rolling_inbound_dst_ports = ""
                rolling_access_packet_count = 0
                rolling_access_flow_count = 0
                rolling_access_unique_dst_ports = 0
                rolling_access_unique_services = 0
                rolling_access_dst_ports = ""
            else:
                rolling_inbound_group = _inbound_to_station(rolling_group, station_ips)
                rolling_access_group = _inbound_access_to_station(rolling_group, station_ips)
                rolling_packet_count = int(len(rolling_group))
                rolling_byte_count = float(rolling_group["byte_count"].fillna(0).sum())
                rolling_flow_count = int(rolling_group["flow_key"].nunique())
                rolling_unique_dst_ports = int(rolling_group["dst_port"].nunique(dropna=True))
                rolling_unique_services = int(rolling_group["service_name"].nunique(dropna=True))
                rolling_inbound_packet_count = int(len(rolling_inbound_group))
                rolling_inbound_flow_count = int(rolling_inbound_group["flow_key"].nunique())
                rolling_inbound_unique_dst_ports = int(rolling_inbound_group["dst_port"].nunique(dropna=True))
                rolling_inbound_unique_services = int(rolling_inbound_group["service_name"].nunique(dropna=True))
                rolling_inbound_dst_ports = _port_list(rolling_inbound_group)
                rolling_access_packet_count = int(len(rolling_access_group))
                rolling_access_flow_count = int(rolling_access_group["flow_key"].nunique())
                rolling_access_unique_dst_ports = int(rolling_access_group["dst_port"].nunique(dropna=True))
                rolling_access_unique_services = int(rolling_access_group["service_name"].nunique(dropna=True))
                rolling_access_dst_ports = _port_list(rolling_access_group)
                rolling_syn_count = int(_sum_numeric_column(rolling_group, "tcp_syn"))
                rolling_rst_count = int(_sum_numeric_column(rolling_group, "tcp_rst"))
                rolling_fin_count = int(_sum_numeric_column(rolling_group, "tcp_fin"))
                rolling_tcp_payload_bytes = _sum_numeric_column(rolling_group, "tcp_payload_bytes")
                rolling_untrusted_peer_packet_count = int(rolling_group["untrusted_peer"].fillna(False).sum())
                rolling_untrusted_peer_flow_count = int(
                    rolling_group[rolling_group["untrusted_peer"].fillna(False)]["flow_key"].nunique()
                )
            if rolling_group.empty:
                rolling_syn_count = 0
                rolling_rst_count = 0
                rolling_fin_count = 0
                rolling_tcp_payload_bytes = 0.0
                rolling_untrusted_peer_packet_count = 0
                rolling_untrusted_peer_flow_count = 0
            effective_sec = max(window_end - rolling_start, window_size_sec)
            rolling_metrics.update(
                {
                    f"rolling_packet_count_{rolling_sec}s": rolling_packet_count,
                    f"rolling_byte_count_{rolling_sec}s": rolling_byte_count,
                    f"rolling_flow_count_{rolling_sec}s": rolling_flow_count,
                    f"rolling_unique_dst_ports_{rolling_sec}s": rolling_unique_dst_ports,
                    f"rolling_unique_services_{rolling_sec}s": rolling_unique_services,
                    f"rolling_inbound_packet_count_{rolling_sec}s": rolling_inbound_packet_count,
                    f"rolling_inbound_flow_count_{rolling_sec}s": rolling_inbound_flow_count,
                    f"rolling_inbound_unique_dst_ports_{rolling_sec}s": rolling_inbound_unique_dst_ports,
                    f"rolling_inbound_unique_services_{rolling_sec}s": rolling_inbound_unique_services,
                    f"rolling_inbound_dst_ports_{rolling_sec}s": rolling_inbound_dst_ports,
                    f"rolling_inbound_packet_rate_{rolling_sec}s": rolling_inbound_packet_count / effective_sec,
                    f"rolling_inbound_flow_rate_{rolling_sec}s": rolling_inbound_flow_count / effective_sec,
                    f"rolling_inbound_access_packet_count_{rolling_sec}s": rolling_access_packet_count,
                    f"rolling_inbound_access_flow_count_{rolling_sec}s": rolling_access_flow_count,
                    f"rolling_inbound_access_unique_dst_ports_{rolling_sec}s": rolling_access_unique_dst_ports,
                    f"rolling_inbound_access_unique_services_{rolling_sec}s": rolling_access_unique_services,
                    f"rolling_inbound_access_dst_ports_{rolling_sec}s": rolling_access_dst_ports,
                    f"rolling_inbound_access_packet_rate_{rolling_sec}s": rolling_access_packet_count / effective_sec,
                    f"rolling_inbound_access_flow_rate_{rolling_sec}s": rolling_access_flow_count / effective_sec,
                    f"rolling_packet_rate_{rolling_sec}s": rolling_packet_count / effective_sec,
                    f"rolling_flow_rate_{rolling_sec}s": rolling_flow_count / effective_sec,
                    f"rolling_syn_count_{rolling_sec}s": rolling_syn_count,
                    f"rolling_rst_count_{rolling_sec}s": rolling_rst_count,
                    f"rolling_fin_count_{rolling_sec}s": rolling_fin_count,
                    f"rolling_syn_rate_{rolling_sec}s": rolling_syn_count / effective_sec,
                    f"rolling_rst_rate_{rolling_sec}s": rolling_rst_count / effective_sec,
                    f"rolling_fin_rate_{rolling_sec}s": rolling_fin_count / effective_sec,
                    f"rolling_tcp_payload_bytes_{rolling_sec}s": rolling_tcp_payload_bytes,
                    f"rolling_untrusted_peer_packet_count_{rolling_sec}s": rolling_untrusted_peer_packet_count,
                    f"rolling_untrusted_peer_flow_count_{rolling_sec}s": rolling_untrusted_peer_flow_count,
                    f"rolling_untrusted_peer_packet_rate_{rolling_sec}s": rolling_untrusted_peer_packet_count / effective_sec,
                }
            )
        label, coarse, fine, role, label_source = _overlap_label(
            window_start,
            window_end,
            attack_windows,
            slot_windows,
            transition_windows,
        )
        if group is None or group.empty:
            packet_count = 0
            byte_count = 0
            flow_count = 0
            src_port = None
            dst_port = None
            protocol = None
            service_name = None
            unique_dst_ports = 0
            unique_services = 0
            inbound_packet_count = 0
            inbound_flow_count = 0
            inbound_unique_dst_ports = 0
            inbound_unique_services = 0
            inbound_dst_ports = ""
            inbound_access_packet_count = 0
            inbound_access_flow_count = 0
            inbound_access_unique_dst_ports = 0
            inbound_access_unique_services = 0
            inbound_access_dst_ports = ""
            syn_count = 0
            ack_count = 0
            rst_count = 0
            fin_count = 0
            tcp_payload_bytes = 0.0
            untrusted_peer_packet_count = 0
            untrusted_peer_flow_count = 0
        else:
            inbound_group = _inbound_to_station(group, station_ips)
            inbound_access_group = _inbound_access_to_station(group, station_ips)
            packet_count = int(len(group))
            byte_count = float(group["byte_count"].fillna(0).sum())
            flow_count = int(group["flow_key"].nunique())
            src_port = group["src_port"].dropna().iloc[0] if group["src_port"].notna().any() else None
            dst_port = group["dst_port"].dropna().iloc[0] if group["dst_port"].notna().any() else None
            protocol = group["protocol"].dropna().iloc[0] if group["protocol"].notna().any() else None
            service_name = group["service_name"].dropna().astype(str).iloc[0] if group["service_name"].notna().any() else None
            unique_dst_ports = int(group["dst_port"].nunique(dropna=True))
            unique_services = int(group["service_name"].nunique(dropna=True))
            inbound_packet_count = int(len(inbound_group))
            inbound_flow_count = int(inbound_group["flow_key"].nunique())
            inbound_unique_dst_ports = int(inbound_group["dst_port"].nunique(dropna=True))
            inbound_unique_services = int(inbound_group["service_name"].nunique(dropna=True))
            inbound_dst_ports = _port_list(inbound_group)
            inbound_access_packet_count = int(len(inbound_access_group))
            inbound_access_flow_count = int(inbound_access_group["flow_key"].nunique())
            inbound_access_unique_dst_ports = int(inbound_access_group["dst_port"].nunique(dropna=True))
            inbound_access_unique_services = int(inbound_access_group["service_name"].nunique(dropna=True))
            inbound_access_dst_ports = _port_list(inbound_access_group)
            syn_count = int(_sum_numeric_column(group, "tcp_syn"))
            ack_count = int(_sum_numeric_column(group, "tcp_ack"))
            rst_count = int(_sum_numeric_column(group, "tcp_rst"))
            fin_count = int(_sum_numeric_column(group, "tcp_fin"))
            tcp_payload_bytes = _sum_numeric_column(group, "tcp_payload_bytes")
            untrusted_peer_packet_count = int(group["untrusted_peer"].fillna(False).sum())
            untrusted_peer_flow_count = int(group[group["untrusted_peer"].fillna(False)]["flow_key"].nunique())
        if label == 1 and label_source == "actual_attack_results" and untrusted_peer_packet_count == 0:
            label = 0
            coarse = "Transition"
            fine = "attack-evidence-gap"
            role = "exclude"
        sample_id = f"{seed_run.scenario_id}:w{offset:04d}"
        rows.append(
            {
                "scenario_run_id": seed_run.scenario_id,
                "station_id": "EVSE-SEED",
                "window_index": offset,
                "timestamp": window_start,
                "binary_label": label,
                "label_coarse": coarse,
                "label_fine": fine,
                "label_source": label_source,
                "window_role": role,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "service_name": service_name,
                "packet_count": packet_count,
                "byte_count": byte_count,
                "flow_count": flow_count,
                "syn_count": syn_count,
                "ack_count": ack_count,
                "rst_count": rst_count,
                "fin_count": fin_count,
                "tcp_payload_bytes": tcp_payload_bytes,
                "untrusted_peer_packet_count": untrusted_peer_packet_count,
                "untrusted_peer_flow_count": untrusted_peer_flow_count,
                "sample_id": sample_id,
                "unique_dst_ports": unique_dst_ports,
                "unique_services": unique_services,
                "inbound_packet_count": inbound_packet_count,
                "inbound_flow_count": inbound_flow_count,
                "inbound_unique_dst_ports": inbound_unique_dst_ports,
                "inbound_unique_services": inbound_unique_services,
                "inbound_dst_ports": inbound_dst_ports,
                "inbound_access_packet_count": inbound_access_packet_count,
                "inbound_access_flow_count": inbound_access_flow_count,
                "inbound_access_unique_dst_ports": inbound_access_unique_dst_ports,
                "inbound_access_unique_services": inbound_access_unique_services,
                "inbound_access_dst_ports": inbound_access_dst_ports,
                "packet_rate": packet_count / window_size_sec,
                "flow_rate": flow_count / window_size_sec,
                "inbound_packet_rate": inbound_packet_count / window_size_sec,
                "inbound_flow_rate": inbound_flow_count / window_size_sec,
                "inbound_access_packet_rate": inbound_access_packet_count / window_size_sec,
                "inbound_access_flow_rate": inbound_access_flow_count / window_size_sec,
                "syn_rate": syn_count / window_size_sec,
                "rst_rate": rst_count / window_size_sec,
                "fin_rate": fin_count / window_size_sec,
                "untrusted_peer_packet_rate": untrusted_peer_packet_count / window_size_sec,
                **rolling_metrics,
                "modality": "network",
                "event_type": "window",
                "source_file": str(seed_run.pcap_path),
                "source_relative_path": str(seed_run.pcap_path),
                "split": "test",
            }
        )
    return pd.DataFrame(rows)
