from __future__ import annotations

from collections.abc import Iterable


BASELINE_METADATA_COLUMNS = {
    "binary_label",
    "label_coarse",
    "label_fine",
    "split",
    "sample_id",
    "source_file",
    "source_relative_path",
    "scenario_run_id",
    "station_id",
    "modality",
    "event_type",
    "label_source",
    "window_role",
    "timestamp",
    "window_index",
    "seed",
    "scenario_type",
    "scenario_mode",
    "run_dir",
    "pcap_path",
    "pattern_key",
    "state",
    "attack",
    "scenario",
    "label",
    "attack-group",
    "attack_group",
    "interface",
    "host_state",
    "power_state",
    "attack_name",
    "scenario_name",
    "scenario_family",
    "label_source",
    "time",
    "time_raw",
    "source_index",
}

BASELINE_TOPOLOGY_COLUMNS = {
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "service_name",
    "csms_peer_id",
}

BASELINE_EXCLUDED_EXACT = BASELINE_METADATA_COLUMNS | BASELINE_TOPOLOGY_COLUMNS

BASELINE_EXCLUDED_SUBSTRINGS = (
    "untrusted_peer",
    "trusted_peer",
    "peer_id",
    "dst_ports",
    "src_ports",
    "unique_dst_ports",
    "unique_src_ports",
    "unique_services",
)


def is_baseline_excluded_feature(column: str) -> bool:
    name = str(column).lower()
    if name in BASELINE_EXCLUDED_EXACT:
        return True
    if name.endswith("_ip") or name.endswith("_ips"):
        return True
    return any(token in name for token in BASELINE_EXCLUDED_SUBSTRINGS)


def baseline_feature_columns(columns: Iterable[str]) -> list[str]:
    return [column for column in columns if not is_baseline_excluded_feature(column)]


def _normalize_protocol(value: object) -> str:
    text = str(value or "").strip().upper()
    return {
        "6": "TCP",
        "6.0": "TCP",
        "17": "UDP",
        "17.0": "UDP",
        "1": "ICMP",
        "1.0": "ICMP",
        "58": "ICMPV6",
        "58.0": "ICMPV6",
    }.get(text, text)


def baseline_feature_frame(frame: object) -> object:
    out = frame.reindex(columns=baseline_feature_columns(frame.columns)).copy()  # type: ignore[attr-defined]
    if "protocol" in out.columns:
        out["protocol"] = out["protocol"].map(_normalize_protocol).astype("string")
    return out
