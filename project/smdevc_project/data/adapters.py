from __future__ import annotations

from pathlib import Path
import re
from typing import Any


ATTACK_WORDS = {
    "attack",
    "malicious",
    "flood",
    "scan",
    "vulnerability",
    "slowloris",
    "cryptojacking",
    "backdoor",
    "fragmentation",
    "fingerprinting",
}

BENIGN_WORDS = {"benign", "normal"}


def selected_role(roles: dict[str, Any], modality: str, role: str) -> str | None:
    return roles.get(modality, {}).get(role, {}).get("selected")


def infer_binary_label_from_text(*values: str | None) -> int | None:
    text = " ".join(value or "" for value in values).lower()
    if any(word in text for word in ATTACK_WORDS) and not any(word in text for word in BENIGN_WORDS):
        return 1
    if any(word in text for word in BENIGN_WORDS):
        return 0
    if any(word in text for word in ATTACK_WORDS):
        return 1
    return None


def station_from_path(path: str) -> str:
    text = Path(path).name
    match = re.search(r"EVSE[-_ ]?([A-Z])", text, flags=re.IGNORECASE)
    if match:
        return f"EVSE-{match.group(1).upper()}"
    return "UNKNOWN"


def scenario_from_path(path: str) -> str:
    return Path(path).stem


def safe_get(row: Any, column: str | None, default: Any = None) -> Any:
    if not column or column not in row:
        return default
    return row[column]


def canonical_role_map(roles: dict[str, Any], modality: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    pairs = {
        "timestamp": "timestamp",
        "start_time": "timestamp",
        "label": "binary_label",
        "src_ip": "src_ip",
        "dst_ip": "dst_ip",
        "src_port": "src_port",
        "dst_port": "dst_port",
        "protocol": "protocol",
        "service": "service_name",
        "packet": "packet_count",
        "byte": "byte_count",
        "flow": "flow_count",
        "connection": "connection_rate",
        "request": "request_count",
        "station": "station_id",
        "session": "session_id",
    }
    for role, canonical in pairs.items():
        col = selected_role(roles, modality, role)
        if col:
            mapping[col] = canonical
    return mapping

